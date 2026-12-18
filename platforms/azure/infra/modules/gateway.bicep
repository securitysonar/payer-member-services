@description('Azure region for API Management.')
param location string

@description('Short unique suffix for globally unique names.')
param suffix string

@description('Resource tags (SSC-01 inventory).')
param tags object

@description('APIM publisher name.')
param publisherName string = 'Neptune Healthcare'

@description('APIM publisher email.')
param publisherEmail string = 'apim-admin@example.com'

@description('APIM SKU (BasicV2 in v1; StandardV2 in v2 for VNet/Private Endpoints).')
@allowed(['BasicV2', 'StandardV2'])
param apimSku string = 'BasicV2'

@description('Entra tenant ID for JWT validation.')
param tenantId string = tenant().tenantId

@description('Expected audience of member OBO tokens.')
param memberTokenAudience string = 'api://az-payer-tools'

@description('Entra Application (client) ID GUID of az-payer-tools-api (emitted as aud in Entra v2.0 tokens).')
param toolsAppId string = ''

@description('Configured directory extension claim name carrying member ID.')
param memberIdClaim string = 'member_id'

@description('Backend Functions EasyAuth audience.')
param functionsBackendAudience string = 'api://az-payer-functions-backend'

@description('User-Assigned Managed Identity for APIM backend hop authentication.')
param apimIdentity object

@description('Base /api URLs of the three isolated Azure Function Apps.')
param claimsBaseUrl string
param benefitsBaseUrl string
param appealsBaseUrl string

var apimName = 'apim-azpayer-${suffix}'

resource apim 'Microsoft.ApiManagement/service@2024-05-01' = {
  name: apimName
  location: location
  tags: tags
  sku: {
    name: apimSku
    capacity: 1
  }
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${apimIdentity.id}': {}
    }
  }
  properties: {
    publisherName: publisherName
    publisherEmail: publisherEmail
  }
}

// Named Values referenced by inbound XML policies (zero secrets, SSC-03).
var namedValues = [
  { name: 'entra-tenant-id', value: tenantId }
  { name: 'member-token-audience', value: memberTokenAudience }
  { name: 'member-token-client-id', value: empty(toolsAppId) ? memberTokenAudience : toolsAppId }
  { name: 'member-id-claim', value: memberIdClaim }
  { name: 'functions-backend-audience', value: functionsBackendAudience }
  { name: 'apim-uami-client-id', value: apimIdentity.clientId }
  { name: 'kill-switch', value: 'false' }
]

resource apimNamedValues 'Microsoft.ApiManagement/service/namedValues@2024-05-01' = [
  for nv in namedValues: {
    parent: apim
    name: nv.name
    properties: {
      displayName: nv.name
      value: nv.value
      secret: false
    }
  }
]

// Three distinct APIM Backends pointing to the three isolated Function Apps.
resource claimsBackend 'Microsoft.ApiManagement/service/backends@2024-05-01' = {
  parent: apim
  name: 'backend-func-claims'
  properties: {
    description: 'Isolated func-claims Azure Function App'
    url: claimsBaseUrl
    protocol: 'http'
  }
}

resource benefitsBackend 'Microsoft.ApiManagement/service/backends@2024-05-01' = {
  parent: apim
  name: 'backend-func-benefits'
  properties: {
    description: 'Isolated func-benefits Azure Function App'
    url: benefitsBaseUrl
    protocol: 'http'
  }
}

resource appealsBackend 'Microsoft.ApiManagement/service/backends@2024-05-01' = {
  parent: apim
  name: 'backend-func-appeals'
  properties: {
    description: 'Isolated func-appeals Azure Function App'
    url: appealsBaseUrl
    protocol: 'http'
  }
}

// Internal REST API wrapping the four Function endpoints (wrapped into MCP below).
resource restApi 'Microsoft.ApiManagement/service/apis@2024-05-01' = {
  parent: apim
  name: 'member-services-rest'
  properties: {
    displayName: 'Neptune Member Services (Internal REST)'
    path: 'internal/member-services'
    protocols: ['https']
    subscriptionRequired: false
    serviceUrl: claimsBaseUrl
  }
}

resource restApiPolicy 'Microsoft.ApiManagement/service/apis/policies@2024-05-01' = {
  parent: restApi
  name: 'policy'
  properties: {
    format: 'rawxml'
    value: loadTextContent('../policies/rest-backend-auth.xml')
  }
  dependsOn: [apimNamedValues]
}

var operations = [
  {
    name: 'list-claims'
    displayName: 'list_claims'
    description: 'List summary claims for the authenticated member.'
    urlTemplate: '/list_claims'
    backendId: claimsBackend.name
    requestTypeName: 'EmptyRequest'
  }
  {
    name: 'get-claim'
    displayName: 'get_claim'
    description: 'Get full details of one claim belonging to the authenticated member by claimId.'
    urlTemplate: '/get_claim'
    backendId: claimsBackend.name
    requestTypeName: 'GetClaimRequest'
  }
  {
    name: 'get-benefits'
    displayName: 'get_benefits'
    description: 'Get the authenticated member plan benefits, deductibles, and copays.'
    urlTemplate: '/get_benefits'
    backendId: benefitsBackend.name
    requestTypeName: 'EmptyRequest'
  }
  {
    name: 'submit-appeal'
    displayName: 'submit_appeal'
    description: 'Submit an appeal on one of the authenticated member own claims with claimId and reason (1-1000 chars).'
    urlTemplate: '/submit_appeal'
    backendId: appealsBackend.name
    requestTypeName: 'SubmitAppealRequest'
  }
]

resource restApiSchemas 'Microsoft.ApiManagement/service/apis/schemas@2024-05-01' = {
  parent: restApi
  name: 'member-services-schemas'
  properties: {
    contentType: 'application/vnd.oai.openapi.components+json'
    document: {
      components: {
        schemas: {
          EmptyRequest: {
            type: 'object'
            properties: {}
          }
          GetClaimRequest: {
            type: 'object'
            required: ['claimId']
            properties: {
              claimId: {
                type: 'string'
                description: 'The claim ID (e.g. CLM-0001)'
              }
            }
          }
          SubmitAppealRequest: {
            type: 'object'
            required: ['claimId', 'reason']
            properties: {
              claimId: {
                type: 'string'
                description: 'The claim ID (e.g. CLM-0002)'
              }
              reason: {
                type: 'string'
                description: 'Why the member is appealing, 1-1000 characters'
              }
            }
          }
        }
      }
    }
  }
}

resource restOperations 'Microsoft.ApiManagement/service/apis/operations@2024-05-01' = [
  for op in operations: {
    parent: restApi
    name: op.name
    properties: {
      displayName: op.displayName
      description: op.description
      method: 'POST'
      urlTemplate: op.urlTemplate
      request: {
        representations: [
          {
            contentType: 'application/json'
            schemaId: restApiSchemas.name
            typeName: op.requestTypeName
          }
        ]
      }
    }
  }
]

resource restOperationPolicies 'Microsoft.ApiManagement/service/apis/operations/policies@2024-05-01' = [
  for (op, i) in operations: {
    parent: restOperations[i]
    name: 'policy'
    properties: {
      format: 'rawxml'
      value: '<policies><inbound><base /><set-backend-service backend-id="${op.backendId}" /></inbound><backend><base /></backend><outbound><base /></outbound><on-error><base /></on-error></policies>'
    }
  }
]

// Native APIM AI Gateway MCP Server exposing the four member tools.
resource mcpApi 'Microsoft.ApiManagement/service/apis@2025-09-01-preview' = {
  parent: apim
  name: 'member-services-mcp'
  properties: {
    type: 'mcp'
    displayName: 'Neptune Member Services MCP Server'
    description: 'Governed MCP server for member claims, benefits, and appeals.'
    path: 'mcp/member-services'
    protocols: ['https']
    subscriptionRequired: false
  }
}

resource mcpPolicy 'Microsoft.ApiManagement/service/apis/policies@2025-09-01-preview' = {
  parent: mcpApi
  name: 'policy'
  properties: {
    format: 'rawxml'
    value: loadTextContent('../policies/mcp-inbound.xml')
  }
  dependsOn: [apimNamedValues]
}

@batchSize(1)
resource mcpTools 'Microsoft.ApiManagement/service/apis/tools@2025-09-01-preview' = [
  for (op, i) in operations: {
    parent: mcpApi
    name: op.name
    properties: {
      displayName: op.displayName
      description: op.description
      operationId: restOperations[i].id
    }
  }
]

// Explicit Azure Monitor diagnostic header logging for SSC-14 audit join (never logs raw tokens).
resource azureMonitorLogger 'Microsoft.ApiManagement/service/loggers@2024-05-01' = {
  parent: apim
  name: 'azuremonitor'
  properties: {
    loggerType: 'azureMonitor'
    description: 'Azure Monitor diagnostic logger for immutable WORM audit join (SSC-14)'
  }
}

resource azureMonitorDiagnostic 'Microsoft.ApiManagement/service/diagnostics@2024-05-01' = {
  parent: apim
  name: 'azuremonitor'
  properties: {
    loggerId: azureMonitorLogger.id
    alwaysLog: 'allErrors'
    logClientIp: true
    sampling: {
      samplingType: 'fixed'
      percentage: 100
    }
    frontend: {
      request: {
        headers: []
      }
      response: {
        headers: [
          'x-ms-invocation-id'
        ]
      }
    }
    backend: {
      request: {
        headers: [
          'x-gateway-request-id'
          'x-audit-oid'
          'x-audit-uti'
        ]
      }
      response: {
        headers: [
          'x-ms-invocation-id'
        ]
      }
    }
  }
}

output apimName string = apim.name
output gatewayUrl string = apim.properties.gatewayUrl
output mcpEndpointUrl string = '${apim.properties.gatewayUrl}/mcp/member-services/mcp'
output apimResourceId string = apim.id
