'use strict';
module.exports = {
  prefix: 'zovoBicepview',
  triesKey: 'zovoBicepview.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditAzureConfig', title: 'Audit Azure IaC & CI security', command: 'zovoBicepview.auditAzureConfig' },
    { id: 'diffAzureConfigs', title: 'Compare two Azure configs', command: 'zovoBicepview.diffAzureConfigs' },
    { id: 'exportAzureInventory', title: 'Export Azure config inventory', command: 'zovoBicepview.exportAzureInventory' },
  ],
};
