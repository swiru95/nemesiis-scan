// NemesIIS lab: deliberately vulnerable Windows Server 2022 VM with IIS and ASP.NET 4.x.
// Resource-group scope. Deploy only into the dedicated lab resource group.

@description('Azure region. Defaults to the resource group location.')
param location string = resourceGroup().location

@description('The only public IPv4 address allowed to reach TCP 80. No default on purpose.')
param allowedSourceIp string

@description('Local administrator user name.')
param adminUsername string = 'labadmin'

@secure()
@description('Local administrator password. Pass it at deploy time, never store it.')
param adminPassword string

@description('VM size. Must be one the subscription has quota for in the region; Standard_D2s_v4 had quota in polandcentral.')
param vmSize string = 'Standard_D2s_v4'

@description('Windows Server image SKU.')
param imageSku string = '2022-datacenter-g2'

@description('Pinned image build. 20348.5773.261025 has no December 2026 fix (System.Web.dll 4.8.4805.0). Check each new image with Get-NemesIISHostState.ps1; the date part alone does not prove it.')
param imageVersion string = '20348.5773.261025'


var vmName = 'nemesiis-lab'
var tags = {
  purpose: 'nemesiis-lab'
}

// Virtual network with one subnet.
resource vnet 'Microsoft.Network/virtualNetworks@2024-05-01' = {
  name: 'vnet-${vmName}'
  location: location
  tags: tags
  properties: {
    addressSpace: {
      addressPrefixes: [
        '10.50.0.0/16'
      ]
    }
    subnets: [
      {
        name: 'snet-${vmName}'
        properties: {
          addressPrefix: '10.50.1.0/24'
          networkSecurityGroup: {
            id: nsg.id
          }
        }
      }
    ]
  }
}

// NSG: exactly one custom inbound allow rule, TCP 80 from the operator address only.
resource nsg 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: 'nsg-${vmName}'
  location: location
  tags: tags
  properties: {
    securityRules: [
      {
        name: 'allow-http-from-operator'
        properties: {
          priority: 100
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefix: '${allowedSourceIp}/32'
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '80'
        }
      }
    ]
  }
}

// Standard static public IP.
resource pip 'Microsoft.Network/publicIPAddresses@2024-05-01' = {
  name: 'pip-${vmName}'
  location: location
  tags: tags
  sku: {
    name: 'Standard'
  }
  properties: {
    publicIPAllocationMethod: 'Static'
    publicIPAddressVersion: 'IPv4'
  }
}

// NIC in the subnet with the public IP.
resource nic 'Microsoft.Network/networkInterfaces@2024-05-01' = {
  name: 'nic-${vmName}'
  location: location
  tags: tags
  properties: {
    ipConfigurations: [
      {
        name: 'ipconfig1'
        properties: {
          privateIPAllocationMethod: 'Dynamic'
          subnet: {
            id: vnet.properties.subnets[0].id
          }
          publicIPAddress: {
            id: pip.id
          }
        }
      }
    ]
  }
}

// Windows VM. Automatic updates off and manual patch mode, so it stays unpatched.
resource vm 'Microsoft.Compute/virtualMachines@2024-07-01' = {
  name: vmName
  location: location
  tags: tags
  properties: {
    hardwareProfile: {
      vmSize: vmSize
    }
    osProfile: {
      computerName: vmName
      adminUsername: adminUsername
      adminPassword: adminPassword
      windowsConfiguration: {
        provisionVMAgent: true
        enableAutomaticUpdates: false
        patchSettings: {
          patchMode: 'Manual'
        }
      }
    }
    storageProfile: {
      imageReference: {
        publisher: 'MicrosoftWindowsServer'
        offer: 'WindowsServer'
        sku: imageSku
        version: imageVersion
      }
      osDisk: {
        createOption: 'FromImage'
        deleteOption: 'Delete'
        managedDisk: {
          storageAccountType: 'StandardSSD_LRS'
        }
      }
    }
    networkProfile: {
      networkInterfaces: [
        {
          id: nic.id
          properties: {
            deleteOption: 'Delete'
          }
        }
      ]
    }
    diagnosticsProfile: {
      bootDiagnostics: {
        enabled: false
      }
    }
  }
}

// Install IIS and ASP.NET 4.x with the default site. Nothing else is deployed.
resource installIis 'Microsoft.Compute/virtualMachines/runCommands@2024-07-01' = {
  parent: vm
  name: 'install-iis-aspnet'
  location: location
  tags: tags
  properties: {
    asyncExecution: false
    timeoutInSeconds: 900
    source: {
      script: 'Install-WindowsFeature Web-Server, Web-Asp-Net45 -IncludeManagementTools'
    }
  }
}

output publicIp string = pip.properties.ipAddress
output vmName string = vm.name
