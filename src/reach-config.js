'use strict';
module.exports = {
  prefix: 'zovoSnowdbxview',
  triesKey: 'zovoSnowdbxview.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditDataCloudConfig', title: 'Audit Data Cloud security', command: 'zovoSnowdbxview.auditDataCloudConfig' },
    { id: 'diffDataCloudConfigs', title: 'Compare two Data Cloud configs', command: 'zovoSnowdbxview.diffDataCloudConfigs' },
    { id: 'exportDataCloudInventory', title: 'Export Data Cloud inventory', command: 'zovoSnowdbxview.exportDataCloudInventory' },
  ],
};
