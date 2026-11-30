# Kubernetes deployment

The chart runs monitoring and analysis. It **never enforces firewall rules**, and its settings cannot
turn enforcement on. Collectors send it flows.

> The chart passed Helm's checks and Kubernetes schema validation. It was **not installed on a live
> cluster**, so try it in a test cluster first.

You need Helm 3, a default storage class, an ingress controller for outside access, and a network
plugin that supports NetworkPolicy. Push the image to your registry, then:

```bash
kubectl create namespace cognisecure
(umask 077; for k in JWT_SECRET NGFW_AUDIT_KEY NGFW_METRICS_TOKEN; do
  echo "$k=$(openssl rand -hex 32)"; done > secrets.env)
kubectl -n cognisecure create secret generic cognisecure-secrets --from-env-file=secrets.env

helm upgrade --install ngfw deploy/helm/cognisecure -n cognisecure \
  --set image.repository=registry.example.com/cognisecure/ngfw \
  --set existingSecret=cognisecure-secrets \
  --set ingress.enabled=true --set ingress.host=ngfw.example.com --set ingress.tlsSecret=ngfw-tls

kubectl -n cognisecure exec -it deploy/ngfw -- python -m ngfw.cli create-user admin
kubectl -n cognisecure exec deploy/ngfw -- python -m ngfw.cli doctor
```

Store `secrets.env` safely: without its audit key, backups of the audit log cannot be verified. Create
the `ngfw-tls` certificate Secret first. Installation stops if the Secret name or TLS setting is missing.

## Good to know

- **One replica only.** State and the audit log have a single writer. Do not add a HorizontalPodAutoscaler
  or raise the replica count. Updates cause a short gap in monitoring.
- **Network access:** only your ingress namespace can connect by default. Add the namespaces of your
  collectors and Prometheus to `networkPolicy.clientNamespaces`. Outbound traffic is limited to DNS, so
  add `networkPolicy.extraEgress` rules for your SIEM, sign-in provider or threat feeds.
- **Sign-in limits** use the ingress controller's address unless you set
  `config.extraEnv.FORWARDED_ALLOW_IPS` to it. Without that, all users share one limit.
- **Data survives an uninstall.** Delete the `ngfw-data` volume claim yourself if you no longer need it.
- **Roll back** with `helm rollback ngfw -n cognisecure`. This restores the software, not the data.
