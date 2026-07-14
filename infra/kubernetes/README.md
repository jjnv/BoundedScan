# Kubernetes reference deployment

These manifests deploy the API, worker and scheduler only. They require reachable PostgreSQL, RabbitMQ and Redis services and a storage class that supports `ReadWriteMany` for generated reports.

They are reference manifests rather than a turnkey production distribution. Replace image names, origins, resource limits, egress policy and storage configuration for the target cluster.

## Secrets

The directory intentionally contains no deployable Secret. Copy `secret.example.yaml.example` outside the repository, replace every value and apply it separately through the cluster's secret-management process.

```powershell
kubectl apply -f infra/kubernetes/namespace.yaml
kubectl apply -f C:\secure\boundedscan-platform-secrets.yaml
kubectl apply -f infra/kubernetes
```

Do not commit the populated secret file. Use an external secret manager or encrypted GitOps secret for a real deployment.

## Network policy

The default policy denies ingress and egress. Included rules allow DNS and control-plane database/broker/cache ports. The worker does not receive general scan egress by default; the cluster operator must add a policy restricted to the explicitly approved target ranges.
