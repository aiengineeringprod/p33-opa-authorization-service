// Azure deployment skeleton for P33. NOT validated against Azure in this project: no cloud calls were made.
// Shape: Container Apps environment, one app with two containers (API and OPA sidecar), PostgreSQL Flexible Server,
// Log Analytics, and a user-assigned managed identity. Secrets are referenced from Key Vault, never inlined.
@description('Azure region for all resources.')
param location string = resourceGroup().location

@description('Short name used as a prefix for resource names.')
@minLength(3)
@maxLength(12)
param namePrefix string = 'p33authz'

@description('Container image for the API (built from backend/Dockerfile, runtime stage).')
param apiImage string

@description('Open Policy Agent image. Pin the tag; the static variant has no shell.')
param opaImage string = 'openpolicyagent/opa:1.23.0-static'

@secure()
@description('PostgreSQL administrator password. Supply from Key Vault at deployment time.')
param dbAdminPassword string

resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: '${namePrefix}-id'
  location: location
}

resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: '${namePrefix}-logs'
  location: location
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: 30
  }
}

resource postgres 'Microsoft.DBforPostgreSQL/flexibleServers@2023-12-01-preview' = {
  name: '${namePrefix}-pg'
  location: location
  sku: {
    name: 'Standard_B1ms'
    tier: 'Burstable'
  }
  properties: {
    version: '16'
    administratorLogin: 'p33admin'
    administratorLoginPassword: dbAdminPassword
    storage: { storageSizeGB: 32 }
    backup: { backupRetentionDays: 7, geoRedundantBackup: 'Disabled' }
    network: { publicNetworkAccess: 'Disabled' }
  }
}

resource environment 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: '${namePrefix}-env'
  location: location
  properties: {
    appLogsConfiguration: {
      destination: 'log-analytics'
      logAnalyticsConfiguration: {
        customerId: logs.properties.customerId
        sharedKey: logs.listKeys().primarySharedKey
      }
    }
  }
}

resource app 'Microsoft.App/containerApps@2024-03-01' = {
  name: '${namePrefix}-api'
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: { '${identity.id}': {} }
  }
  properties: {
    managedEnvironmentId: environment.id
    configuration: {
      ingress: { external: false, targetPort: 8000, transport: 'http' }
    }
    template: {
      containers: [
        {
          name: 'api'
          image: apiImage
          resources: { cpu: json('0.5'), memory: '1Gi' }
          env: [
            { name: 'OPA_URL', value: 'http://localhost:8181' }
            { name: 'FAULT_INJECTION', value: 'false' }
            // DATABASE_URL and AUTH_KEYS must be bound from Key Vault secrets in the deployment pipeline.
          ]
        }
        {
          name: 'opa'
          image: opaImage
          command: ['run', '--server', '--addr=0.0.0.0:8181', '/policies']
          resources: { cpu: json('0.25'), memory: '0.5Gi' }
          // The Rego files are baked into a policy image or mounted from a bundle; see deploy/azure/README.md.
        }
      ]
      scale: { minReplicas: 1, maxReplicas: 3 }
    }
  }
}

output apiFqdn string = app.properties.configuration.ingress.fqdn
