#!/usr/bin/env bash
# deploy.sh — build the image (linux/arm64), push it to ECR, and roll the ECS service onto it.
#   ./infra/deploy.sh             # tag = short git sha
# The service runs one task: ECS stops the old task before starting the new one (~1 min of downtime).
set -euo pipefail
cd "$(dirname "$0")/.."
export PULUMI_BACKEND_URL=${PULUMI_BACKEND_URL:-https://api.pulumi.com}
STACK=${STACK:-Oppizi-Technologies-Inc/prod}
REGION=${AWS_REGION:-us-east-1}
TAG=$(git rev-parse --short HEAD)
[[ -z "$(git status --porcelain)" ]] || TAG="$TAG-dirty-$(date -u +%H%M%S)"

out() { (cd infra && pulumi stack output "$1" --stack "$STACK"); }
REPO=$(out ecrRepository)
REGISTRY=${REPO%%/*}

# Registry auth through a per-run credential helper instead of `docker login`: on macOS the CLI otherwise stores the
# token in the keychain, where an ECR item created by another tool can block it (-25299). Nothing is written to disk.
export DOCKER_CONFIG=$(mktemp -d); trap 'rm -rf "$DOCKER_CONFIG"' EXIT
REAL=${HOME}/.docker
mkdir "$DOCKER_CONFIG/bin"
cat > "$DOCKER_CONFIG/bin/docker-credential-doop-ecr" <<HELPER
#!/usr/bin/env bash
case "\$1" in
  get) cat >/dev/null; printf '{"ServerURL":"%s","Username":"AWS","Secret":"%s"}' "$REGISTRY" "\$(aws ecr get-login-password --region $REGION)" ;;
  list) echo '{}' ;;
  *) cat >/dev/null ;;
esac
HELPER
chmod 700 "$DOCKER_CONFIG/bin/docker-credential-doop-ecr"
export PATH="$DOCKER_CONFIG/bin:$PATH"
REGISTRY="$REGISTRY" node -e 'const fs=require("fs");const p=process.argv[1];const c=fs.existsSync(p)?JSON.parse(fs.readFileSync(p,"utf8")):{};delete c.auths;delete c.credsStore;c.credHelpers={...(c.credHelpers||{}),[process.env.REGISTRY]:"doop-ecr"};process.stdout.write(JSON.stringify(c))' "$REAL/config.json" > "$DOCKER_CONFIG/config.json"
for d in contexts cli-plugins buildx; do [[ -e "$REAL/$d" ]] && ln -s "$REAL/$d" "$DOCKER_CONFIG/$d" || true; done

# Upstream Dockerfile untouched; infra/Dockerfile.aws only adds the RDS CA bundle on top.
docker build --platform linux/arm64 -t "doop-base:$TAG" .
docker build --platform linux/arm64 -f infra/Dockerfile.aws --build-arg BASE="doop-base:$TAG" -t "$REPO:$TAG" infra
docker push "$REPO:$TAG"
echo "deploy: pushed $REPO:$TAG"

(cd infra && pulumi config set imageTag "$TAG" --stack "$STACK" && pulumi config set desiredCount 1 --stack "$STACK" \
  && pulumi up --stack "$STACK" --yes --skip-preview --suppress-progress)
aws ecs wait services-stable --cluster "$(out clusterName)" --services "$(out serviceName)" --region "$REGION"
echo "deploy: running $TAG → $(out url)"
