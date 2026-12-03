# Azure deployment (skeleton, not validated)

`main.bicep` sketches the target shape: a Container Apps environment with the API and the OPA sidecar in one revision,
PostgreSQL Flexible Server on private access, Log Analytics, and a managed identity.

Status: **not deployed and not validated**. No Azure calls were made. Run `az bicep build --file main.bicep`
before use, then complete these gaps:

- Bind `DATABASE_URL` and `AUTH_KEYS` from Key Vault secrets. They are not inlined.
- Add a private endpoint or VNet integration for PostgreSQL. The template disables public access, which the API also needs
  a network path to reach.
- Ship the Rego files inside a policy image or as an OPA bundle. Do not mount from a laptop path.
- Export OTLP traces to Application Insights or a collector. The API reads `OTEL_EXPORTER_OTLP_ENDPOINT`.
- Give the API an explicit ingress path from the UI, and restrict it with an IP or identity rule.
