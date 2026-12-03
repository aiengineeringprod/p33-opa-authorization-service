# OPA policy sidecar: authz domain policies baked in at build time (no runtime bind mount).
FROM openpolicyagent/opa:1.23.0-static
COPY --from=authz_src . /policies
