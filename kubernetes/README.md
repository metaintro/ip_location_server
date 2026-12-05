# Example Kubernetes ingress

These example manifests use `location.ep-u-nw.de`; they do not provision DNS or
change the cluster's TLS policy. The Ingress terminates TLS and forwards
plaintext HTTP and gRPC to the ClusterIP. Leave `HTTP_USE_SSL` and `GRPC_USE_SSL`
off for this topology.

Obtain approval from a Metaintro engineer before applying these Ingresses to
production.

With community ingress-nginx, the controller ConfigMap's `ssl-protocols`
controls the listener for both routes. If deployed to Metaintro's RKE2 cluster,
[rke2-cluster#2454](https://github.com/metaintro/rke2-cluster/pull/2454) merged
the TLS 1.3-only origin policy into Git. Follow the [cluster rollout runbook](https://github.com/metaintro/rke2-cluster/blob/main/docs/runbooks/pqc-tls13-ingress.md)
to verify the live policy, and confirm that direct HTTP and gRPC clients support
TLS 1.3 before requiring it. A proxy in front of ingress negotiates TLS to the
origin separately from its clients.
