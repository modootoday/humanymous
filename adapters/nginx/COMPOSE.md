# Nginx adapter Compose home

Source-bound clean-room Linux component pilots for Nginx 1.30.6 (`native-pilot`,
`Dockerfile.native`) and Nginx 1.26.3 LTS (`native-pilot-lts`, `Dockerfile.lts`,
`--profile lts`) running under `network_mode: none`, `user: "65532:65532"`, and
`read_only: true`. Component pilot only — `full_product_qualified` stays
`"false"`.

```bash
# Windows Docker Desktop affinity (rule 96):
#   "C:/Program Files/Docker/Docker/resources/bin/docker.exe" --context desktop-linux ...
docker compose -p humanymous-nginx-native -f adapters/nginx/compose.yaml --profile lts config --quiet
docker compose -p humanymous-nginx-native -f adapters/nginx/compose.yaml build native-pilot
docker compose -p humanymous-nginx-native -f adapters/nginx/compose.yaml run --rm native-pilot
docker compose -p humanymous-nginx-native -f adapters/nginx/compose.yaml --profile lts build native-pilot-lts
docker compose -p humanymous-nginx-native -f adapters/nginx/compose.yaml --profile lts run --rm native-pilot-lts
docker compose -p humanymous-nginx-native -f adapters/nginx/compose.yaml --profile lts down --remove-orphans
```

Lab matrix: `deployments/lab/ENVIRONMENTS.md`.
