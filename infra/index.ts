import * as aws from '@pulumi/aws';
import * as pulumi from '@pulumi/pulumi';
import * as random from '@pulumi/random';
import { oidcEnvironment, oppiziAuthRegistration, verifyOppiziAuth } from './auth';

// doop on AWS: one Fargate task (API + client + Chromium) behind an ALB in private subnets, a dedicated RDS Postgres,
// uploaded assets in S3 (task role, no static keys), mail through SES SMTP. Every secret is generated here by
// @pulumi/random and lands in Secrets Manager; nobody types or reads a value. Company-specific bits are stack config.
const cfg = new pulumi.Config();
// Resource names derive from this: never change it on an existing stack (it would replace every resource).
const name = cfg.get('name') ?? 'doop';
const vpcId = cfg.require('vpcId');
const privateSubnetIds = cfg.requireObject<string[]>('privateSubnetIds');
const publicSubnetIds = cfg.requireObject<string[]>('publicSubnetIds');
const zoneName = cfg.require('zone');
const domain = cfg.require('domain');
const signupDomains = cfg.get('signupEmailDomains') ?? '';
const adminEmails = cfg.get('adminEmails') ?? '';
const emailFromAddress = cfg.require('emailFromAddress');
const emailFromName = cfg.get('emailFromName') ?? 'Doop';
// Sign-in with Oppizi (infra/auth.ts): off until both the issuer and the console's client id are set.
const oidcIssuer = cfg.get('oidcIssuer') ?? '';
const oidcClientId = cfg.get('oidcClientId') ?? '';
const oppiziAuth = oidcIssuer && oidcClientId
  ? oppiziAuthRegistration({
      issuer: oidcIssuer, clientId: oidcClientId, domain, slug: name, providerName: cfg.get('oidcProviderName') ?? 'SSO',
    })
  : null;
// Stays 0 until an image is pushed (deploy.sh sets imageTag and 1).
const desiredCount = Number(cfg.get('desiredCount') ?? '0');
const imageTag = cfg.get('imageTag') ?? 'latest';
const cpu = cfg.get('cpu') ?? '1024';
const memory = cfg.get('memory') ?? '3072';
const dbInstanceClass = cfg.get('dbInstanceClass') ?? 'db.t4g.micro';
const tags = { app: name, owner: 'platform', 'managed-by': 'pulumi' };

const region = aws.getRegionOutput().region;
const account = aws.getCallerIdentityOutput().accountId;
const zone = aws.route53.getZoneOutput({ name: zoneName, privateZone: false });
const cert = aws.acm.getCertificateOutput({ domain: cfg.get('certDomain') ?? `*.${zoneName}`, statuses: ['ISSUED'], mostRecent: true });

// ---------- image + logs ----------
const repo = new aws.ecr.Repository(name, { name, imageScanningConfiguration: { scanOnPush: true }, imageTagMutability: 'MUTABLE', tags });
new aws.ecr.LifecyclePolicy(name, {
  repository: repo.name,
  policy: JSON.stringify({ rules: [{ rulePriority: 1, description: 'keep last 10 images', selection: { tagStatus: 'any', countType: 'imageCountMoreThan', countNumber: 10 }, action: { type: 'expire' } }] }),
});
const logs = new aws.cloudwatch.LogGroup(name, { name: `/ecs/${name}`, retentionInDays: 30, tags });

// ---------- assets bucket ----------
const bucket = new aws.s3.Bucket(name, { bucket: pulumi.interpolate`${name}-assets-${account}`, tags });
new aws.s3.BucketPublicAccessBlock(name, { bucket: bucket.id, blockPublicAcls: true, blockPublicPolicy: true, ignorePublicAcls: true, restrictPublicBuckets: true });
new aws.s3.BucketOwnershipControls(name, { bucket: bucket.id, rule: { objectOwnership: 'BucketOwnerEnforced' } });
new aws.s3.BucketServerSideEncryptionConfiguration(name, { bucket: bucket.id, rules: [{ applyServerSideEncryptionByDefault: { sseAlgorithm: 'AES256' } }] });
// Versioning is the backup: an overwritten or deleted upload can be restored for 30 days.
new aws.s3.BucketVersioning(name, { bucket: bucket.id, versioningConfiguration: { status: 'Enabled' } });
new aws.s3.BucketLifecycleConfiguration(name, {
  bucket: bucket.id,
  rules: [{ id: 'expire-old-versions', status: 'Enabled', filter: {}, noncurrentVersionExpiration: { noncurrentDays: 30 }, abortIncompleteMultipartUpload: { daysAfterInitiation: 7 } }],
});
new aws.s3.BucketPolicy(name, {
  bucket: bucket.id,
  policy: bucket.arn.apply((arn) => JSON.stringify({
    Version: '2012-10-17',
    Statement: [{ Sid: 'TlsOnly', Effect: 'Deny', Principal: '*', Action: 's3:*', Resource: [arn, `${arn}/*`], Condition: { Bool: { 'aws:SecureTransport': 'false' } } }],
  })),
});

// ---------- network ----------
const albSg = new aws.ec2.SecurityGroup(`${name}-alb`, {
  vpcId, description: `${name} ALB: HTTPS from anywhere (the app signs people in)`,
  ingress: [
    { protocol: 'tcp', fromPort: 443, toPort: 443, cidrBlocks: ['0.0.0.0/0'], ipv6CidrBlocks: ['::/0'] },
    { protocol: 'tcp', fromPort: 80, toPort: 80, cidrBlocks: ['0.0.0.0/0'], ipv6CidrBlocks: ['::/0'] },
  ],
  egress: [{ protocol: '-1', fromPort: 0, toPort: 0, cidrBlocks: ['0.0.0.0/0'] }],
  tags: { ...tags, Name: `${name}-alb` },
});
const taskSg = new aws.ec2.SecurityGroup(`${name}-task`, {
  vpcId, description: `${name} task: app port from the ALB only`,
  ingress: [{ protocol: 'tcp', fromPort: 4400, toPort: 4400, securityGroups: [albSg.id] }],
  // Egress: model APIs, URL imports and screenshots (NAT), S3, Secrets Manager, SES, Postgres.
  egress: [{ protocol: '-1', fromPort: 0, toPort: 0, cidrBlocks: ['0.0.0.0/0'] }],
  tags: { ...tags, Name: `${name}-task` },
});
const dbSg = new aws.ec2.SecurityGroup(`${name}-db`, {
  vpcId, description: `${name} Postgres: 5432 from the task only`,
  ingress: [{ protocol: 'tcp', fromPort: 5432, toPort: 5432, securityGroups: [taskSg.id] }],
  tags: { ...tags, Name: `${name}-db` },
});

// ---------- database (dedicated instance: no other project's tables) ----------
const dbPassword = new random.RandomPassword(`${name}-db`, { length: 40, special: false });
const dbSubnets = new aws.rds.SubnetGroup(name, { name, subnetIds: privateSubnetIds, tags });
const db = new aws.rds.Instance(name, {
  identifier: name,
  engine: 'postgres', engineVersion: '17', instanceClass: dbInstanceClass,
  allocatedStorage: 20, maxAllocatedStorage: 100, storageType: 'gp3', storageEncrypted: true,
  dbName: 'doop', username: 'doop', password: dbPassword.result,
  dbSubnetGroupName: dbSubnets.name, vpcSecurityGroupIds: [dbSg.id], publiclyAccessible: false,
  caCertIdentifier: 'rds-ca-rsa2048-g1',
  backupRetentionPeriod: 7, copyTagsToSnapshot: true, autoMinorVersionUpgrade: true,
  deletionProtection: true, skipFinalSnapshot: false, finalSnapshotIdentifier: `${name}-final`,
  applyImmediately: true,
  tags,
}, { ignoreChanges: ['engineVersion'] });

// ---------- mail (SES SMTP needs a key: scoped to sending as the one From address) ----------
const smtpUser = new aws.iam.User(`${name}-ses-smtp`, { name: `${name}-ses-smtp`, tags });
new aws.iam.UserPolicy(`${name}-ses-smtp`, {
  user: smtpUser.name,
  policy: JSON.stringify({
    Version: '2012-10-17',
    Statement: [{ Effect: 'Allow', Action: 'ses:SendRawEmail', Resource: '*', Condition: { StringEquals: { 'ses:FromAddress': emailFromAddress } } }],
  }),
});
const smtpKey = new aws.iam.AccessKey(`${name}-ses-smtp`, { user: smtpUser.name });

// ---------- generated secrets ----------
const authSecret = new random.RandomPassword(`${name}-auth`, { length: 64, special: false });
// SECRETS_ENCRYPTION_KEYS keyring entry (id:base64-32-bytes). Rotate by adding k2 first, keeping k1 after it.
const encKey = new random.RandomBytes(`${name}-enc-k1`, { length: 32 });
const appSecret = new aws.secretsmanager.Secret(`${name}-app`, { name: `${name}/app`, description: 'generated by Pulumi: DATABASE_URL, auth + encryption keys, SES SMTP', tags });
new aws.secretsmanager.SecretVersion(`${name}-app`, {
  secretId: appSecret.id,
  secretString: pulumi.secret(pulumi.all([db.address, dbPassword.result, authSecret.result, encKey.base64, smtpKey.id, smtpKey.sesSmtpPasswordV4]).apply(
    ([host, pw, auth, key, smtpUserName, smtpPass]) => JSON.stringify({
      DATABASE_URL: `postgresql://doop:${pw}@${host}:5432/doop?sslmode=verify-full&sslrootcert=/app/certs/rds-global-bundle.pem`,
      BETTER_AUTH_SECRET: auth,
      SECRETS_ENCRYPTION_KEYS: `k1:${key}`,
      SMTP_USER: smtpUserName,
      SMTP_PASS: smtpPass,
    }),
  )),
});

// ---------- IAM ----------
const assume = JSON.stringify({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: 'ecs-tasks.amazonaws.com' }, Action: 'sts:AssumeRole' }] });
const execRole = new aws.iam.Role(`${name}-exec`, { name: `${name}-exec`, assumeRolePolicy: assume, tags });
new aws.iam.RolePolicyAttachment(`${name}-exec`, { role: execRole.name, policyArn: 'arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy' });
new aws.iam.RolePolicy(`${name}-exec-secrets`, {
  role: execRole.id,
  policy: appSecret.arn.apply((arn) => JSON.stringify({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: 'secretsmanager:GetSecretValue', Resource: arn }] })),
});
const taskRole = new aws.iam.Role(`${name}-task`, { name: `${name}-task`, assumeRolePolicy: assume, tags });
new aws.iam.RolePolicy(`${name}-task-s3`, {
  role: taskRole.id,
  policy: bucket.arn.apply((arn) => JSON.stringify({
    Version: '2012-10-17',
    Statement: [
      { Effect: 'Allow', Action: ['s3:ListBucket'], Resource: arn },
      { Effect: 'Allow', Action: ['s3:GetObject', 's3:PutObject', 's3:DeleteObject'], Resource: `${arn}/*` },
    ],
  })),
});

// ---------- load balancer ----------
// Long idle timeout: canvas sync and MCP calls hold connections open.
const alb = new aws.lb.LoadBalancer(name, {
  name, loadBalancerType: 'application', internal: false, subnets: publicSubnetIds, securityGroups: [albSg.id],
  idleTimeout: 1200, dropInvalidHeaderFields: true, tags,
});
const tg = new aws.lb.TargetGroup(`${name}-app`, {
  name: `${name}-app`, port: 4400, protocol: 'HTTP', targetType: 'ip', vpcId, deregistrationDelay: 30,
  healthCheck: { path: '/healthz', matcher: '200-299', interval: 30, healthyThreshold: 2, unhealthyThreshold: 5, timeout: 10 },
  tags,
});
new aws.lb.Listener(`${name}-http`, {
  loadBalancerArn: alb.arn, port: 80, protocol: 'HTTP',
  defaultActions: [{ type: 'redirect', redirect: { protocol: 'HTTPS', port: '443', statusCode: 'HTTP_301' } }],
});
const https = new aws.lb.Listener(`${name}-https`, {
  loadBalancerArn: alb.arn, port: 443, protocol: 'HTTPS', sslPolicy: 'ELBSecurityPolicy-TLS13-1-2-2021-06', certificateArn: cert.arn,
  defaultActions: [{ type: 'fixed-response', fixedResponse: { contentType: 'text/plain', statusCode: '404', messageBody: 'not found' } }],
});
new aws.lb.ListenerRule(`${name}-app`, { listenerArn: https.arn, priority: 10, conditions: [{ hostHeader: { values: [domain] } }], actions: [{ type: 'forward', targetGroupArn: tg.arn }] });
new aws.route53.Record(name, { zoneId: zone.zoneId, name: domain, type: 'A', aliases: [{ name: alb.dnsName, zoneId: alb.zoneId, evaluateTargetHealth: false }] });

// ---------- service ----------
const cluster = new aws.ecs.Cluster(name, { name, settings: [{ name: 'containerInsights', value: 'enabled' }], tags });
const image = pulumi.interpolate`${repo.repositoryUrl}:${imageTag}`;
const taskDef = new aws.ecs.TaskDefinition(name, {
  family: name, requiresCompatibilities: ['FARGATE'], networkMode: 'awsvpc', cpu, memory,
  runtimePlatform: { operatingSystemFamily: 'LINUX', cpuArchitecture: 'ARM64' },
  executionRoleArn: execRole.arn, taskRoleArn: taskRole.arn,
  containerDefinitions: pulumi.all([image, bucket.bucket, appSecret.arn, logs.name, region]).apply(
    ([img, bucketName, appArn, logGroup, reg]) => JSON.stringify([{
      name, image: img, essential: true,
      portMappings: [{ containerPort: 4400, protocol: 'tcp' }],
      stopTimeout: 60,
      environment: [
        { name: 'NODE_ENV', value: 'production' },
        { name: 'PORT', value: '4400' },
        { name: 'BETTER_AUTH_URL', value: `https://${domain}` },
        { name: 'BUCKET', value: bucketName },
        { name: 'REGION', value: reg },
        { name: 'SMTP_HOST', value: `email-smtp.${reg}.amazonaws.com` },
        { name: 'SMTP_PORT', value: '587' },
        { name: 'EMAIL_FROM', value: `${emailFromName} <${emailFromAddress}>` },
        ...(signupDomains ? [{ name: 'SIGNUP_EMAIL_DOMAINS', value: signupDomains }] : []),
        ...(adminEmails ? [{ name: 'ADMIN_EMAILS', value: adminEmails }] : []),
        ...(oppiziAuth ? oidcEnvironment(oppiziAuth) : []),
      ],
      secrets: ['DATABASE_URL', 'BETTER_AUTH_SECRET', 'SECRETS_ENCRYPTION_KEYS', 'SMTP_USER', 'SMTP_PASS']
        .map((key) => ({ name: key, valueFrom: `${appArn}:${key}::` })),
      logConfiguration: { logDriver: 'awslogs', options: { 'awslogs-group': logGroup, 'awslogs-region': reg, 'awslogs-stream-prefix': name } },
    }]),
  ),
  tags,
});

// One task: canvases are held in memory by the process serving them, so a deploy stops the old task before starting
// the new one (~1 min of downtime) instead of running two writers side by side.
const service = new aws.ecs.Service(name, {
  name, cluster: cluster.arn, taskDefinition: taskDef.arn, desiredCount: Math.min(desiredCount, 1), launchType: 'FARGATE',
  deploymentMaximumPercent: 100, deploymentMinimumHealthyPercent: 0,
  deploymentCircuitBreaker: { enable: true, rollback: true },
  // Boot runs Drizzle migrations before the server listens.
  healthCheckGracePeriodSeconds: 180,
  networkConfiguration: { subnets: privateSubnetIds, securityGroups: [taskSg.id], assignPublicIp: false },
  loadBalancers: [{ targetGroupArn: tg.arn, containerName: name, containerPort: 4400 }],
  propagateTags: 'SERVICE',
  tags,
}, { dependsOn: [https] });

export const url = `https://${domain}`;
export const mcpUrl = `https://${domain}/mcp`;
export const ecrRepository = repo.repositoryUrl;
export const clusterName = cluster.name;
export const serviceName = service.name;
export const bucketName = bucket.bucket;
export const dbEndpoint = db.address;
export const appSecretId = appSecret.name;
export const logGroup = logs.name;
// Fails preview and up when the console's client or redirect URI no longer matches infra/auth.ts.
export const oppiziAuthClient = oppiziAuth ? pulumi.output(verifyOppiziAuth(oppiziAuth)) : 'sign-in with Oppizi off';
