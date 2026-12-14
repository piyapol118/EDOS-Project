--checking service (need sudo)
- sudo kubectl get pods,svc,hpa -n default
- sudo kubectl get deploy -n default
- sudo kubectl get hpa -w -n default
- sudo kubectl top pods -n default --containers

--setup infra: sidecar (NodePort 32001)
- sudo kubectl apply -f infra/sidecar/envoy-config.yaml
- sudo kubectl apply -f infra/sidecar/nginx-edos-target.yaml
- sudo kubectl rollout restart deployment/nginx-edos-sidecar-target -n default

--setup infra: lb / gateway (NodePort 32000)
- sudo kubectl apply -f ratelimit-config.yaml
- sudo kubectl apply -f infra/lb/envoy-gateway.yaml
- sudo kubectl apply -f infra/lb/nginx-edos-target-lb.yaml
- sudo kubectl rollout restart deployment/envoy-gateway-deployment -n default

--setup tls secret (if needed)
- sudo kubectl create secret tls envoy-certs --cert=infra/certs/tls.crt --key=infra/certs/tls.key -n default

--entropy detector
- sudo kubectl apply -f entropy-detector/entropy-detector.yaml
- sudo kubectl rollout restart deployment/entropy-detector -n default
- sudo kubectl rollout status deployment/entropy-detector -n default
- sudo kubectl logs -f deployment/entropy-detector -n default --tail=50
- sudo python3 entropy-detector/tools/clear_blocked_ips.py

--checking envoy sidecar logs
- sudo kubectl logs -l app=nginx-sidecar-target -c envoy-sidecar -n default --tail=30

--start traffic (locust-bot)
- sudo kubectl apply -f locust-bot/normal/normal/normal-traffic.yaml
- sudo kubectl apply -f locust-bot/normal/normal/locust-light.yaml
- sudo kubectl apply -f locust-bot/mid/normal/locust-mid.yaml
- sudo kubectl apply -f locust-bot/mid/yoyo/locust-mid-yoyo.yaml
- sudo kubectl apply -f locust-bot/heavy/normal/locust-heavy.yaml
- sudo kubectl apply -f locust-bot/heavy/normal/locust-flood-burst.yaml
- sudo kubectl apply -f locust-bot/heavy/yoyo/locust-heavy-yoyo.yaml

--scale down traffic (replicas=0)
- sudo kubectl scale deployment normal-traffic locust-flood-burst --replicas=0 -n default
- sudo kubectl scale deployment normal-traffic locust-flood-burst locust-heavy-bot locust-heavy-yoyo locust-medium-bot locust-mid-yoyo --replicas=0 -n default

--scale down infra (replicas=0)
- sudo kubectl scale deployment nginx-edos-sidecar-target --replicas=0 -n default
- sudo kubectl scale deployment envoy-gateway-deployment nginx-edos-target --replicas=0 -n default
- sudo kubectl scale deployment entropy-detector --replicas=0 -n default