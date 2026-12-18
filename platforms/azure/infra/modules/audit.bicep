@description('Azure region for the immutable audit sink.')
param location string

@description('Short unique suffix for globally unique names.')
param suffix string

@description('Resource tags (SSC-01 inventory).')
param tags object

@description('Name of the existing APIM instance to stream GatewayLogs and GatewayMCPLogs from.')
param apimName string

@description('WORM time-based retention in days (unlocked 1-day in ephemeral dev; lock in prod).')
@minValue(1)
param wormRetentionDays int = 1

@description('Optional operator Entra object ID granted read-only Storage Blob Data Reader for prove_ssc07.py.')
param auditorPrincipalId string = ''

var auditStorageName = toLower('stazpayeraud${suffix}')
var storageBlobDataReaderRoleId = '2a2b9908-6ea1-4ae2-8e65-a410df84e7d1'

// Exact container names Azure Monitor Diagnostic Settings writes append blobs into for APIM.
var diagnosticContainers = [
  'insights-logs-gatewaylogs'
  'insights-logs-gatewaymcplogs'
]

resource apim 'Microsoft.ApiManagement/service@2024-05-01' existing = {
  name: apimName
}

// Dedicated Audit Log Analytics Workspace — ZERO RBAC grants to Agent or Function MIs (SSC-14).
resource auditWorkspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: 'law-azpayer-audit-${suffix}'
  location: location
  tags: tags
  properties: {
    sku: {
      name: 'PerGB2018'
    }
    retentionInDays: 90
  }
}

// Dedicated WORM Audit Storage Account — ZERO RBAC grants to Agent or Function MIs (SSC-03, SSC-14).
resource auditStorage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: auditStorageName
  location: location
  tags: tags
  sku: {
    name: 'Standard_LRS'
  }
  kind: 'StorageV2'
  properties: {
    allowSharedKeyAccess: false
    allowBlobPublicAccess: false
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
    networkAcls: {
      defaultAction: 'Allow'
      bypass: 'AzureServices'
    }
  }
}

resource blobService 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' = {
  parent: auditStorage
  name: 'default'
}

resource logContainers 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = [
  for name in diagnosticContainers: {
    parent: blobService
    name: name
    properties: {
      publicAccess: 'None'
    }
  }
]

// WORM immutability with allowProtectedAppendWrites=true so Azure Monitor append blobs succeed.
resource wormPolicies 'Microsoft.Storage/storageAccounts/blobServices/containers/immutabilityPolicies@2023-05-01' = [
  for (name, i) in diagnosticContainers: {
    parent: logContainers[i]
    name: 'default'
    properties: {
      immutabilityPeriodSinceCreationInDays: wormRetentionDays
      allowProtectedAppendWrites: true
    }
  }
]

// Optional read-only access for operator running scripts/prove_ssc07.py (no write permission).
resource auditorReadRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (!empty(auditorPrincipalId)) {
  scope: auditStorage
  name: guid(auditStorage.id, auditorPrincipalId, storageBlobDataReaderRoleId)
  properties: {
    roleDefinitionId: subscriptionResourceId(
      'Microsoft.Authorization/roleDefinitions',
      storageBlobDataReaderRoleId
    )
    principalId: auditorPrincipalId
    principalType: 'User'
  }
}

// Control-plane APIM Diagnostic Setting streaming GatewayLogs + GatewayMCPLogs to WORM + Audit LAW.
resource apimAuditDiagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  scope: apim
  name: 'apim-immutable-audit'
  properties: {
    storageAccountId: auditStorage.id
    workspaceId: auditWorkspace.id
    logs: [
      {
        category: 'GatewayLogs'
        enabled: true
      }
      {
        category: 'GatewayMCPLogs'
        enabled: true
      }
    ]
  }
  dependsOn: [wormPolicies]
}

output auditStorageAccountName string = auditStorage.name
output auditBlobEndpoint string = auditStorage.properties.primaryEndpoints.blob
output auditWorkspaceId string = auditWorkspace.id
output auditWorkspaceName string = auditWorkspace.name
