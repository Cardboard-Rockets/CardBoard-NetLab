function(plan) {
    // Cisco PT 8.2.2 official IPC API. Execute only in a new empty document.
    var n=ipc.network(), ws=ipc.appWindow().getActiveWorkspace().getLogicalWorkspace();
    if(n.getDeviceCount()!==0 || n.getLinkCount()!==0 || ws.getCanvasItemIds().length!==0) throw 'Open a new empty Packet Tracer project first; nothing was changed.';
    var f=ipc.hardwareFactory().devices(), catalog={}, devices={}, ports={}, kinds={}, report=(plan.warnings||[]).slice();
    for(var i=0;i<f.getAvailableDeviceCount();i++){var descriptor=f.getAvailableDeviceAt(i);catalog[descriptor.getModel()]=descriptor.getType();}
    function mask(prefix){var m=[],bits=prefix;for(var j=0;j<4;j++){var b=Math.min(8,bits);m.push(b===0?0:256-Math.pow(2,8-b));bits-=b;}return m.join('.');}
    function cmd(d,text,mode){var r=d.enterCommand(text,mode||'');if(r.first!==0||/%\s*(Invalid|Incomplete|Ambiguous|Error)/i.test(r.second||''))throw d.getName()+': '+text+' -> status '+r.first+' '+r.second;}
    function keys(x){return Object.keys(x||{});}
    function check(x,msg){if(!x)throw msg;}
    function classify(name){if(/^(FastEthernet|GigabitEthernet|Ethernet|TenGigabitEthernet)/i.test(name)||/^(Switch|PC|Network|Port\s*1)$/i.test(name))return 'Copper';if(/^Serial/i.test(name))return 'Serial';if(/^Fiber/i.test(name))return 'Fiber';if(/^(Console|RS232)$/i.test(name))return 'Console';return '';}
    function speed(name){return /^GigabitEthernet/i.test(name)?1000:/^FastEthernet/i.test(name)?100:/^Ethernet/i.test(name)?10:100;}
    function mapPorts(d,spec){var avail=[],mapped={},taken={};for(var p=0;p<d.getPortCount();p++)avail.push(d.getPortAt(p).getName());
      // Reserve exact names before assigning any substitute to avoid stealing a later port.
      for(var e=0;e<spec.ports.length;e++){var exact=spec.ports[e];if(avail.indexOf(exact.name)>=0&&!taken[exact.name]){mapped[exact.id]=exact.name;taken[exact.name]=true;}}
      for(var q=0;q<spec.ports.length;q++){var v=spec.ports[q],name=null;if(mapped[v.id]!==undefined)continue;var k;
        if(name===null){var best=-1;for(k=0;k<avail.length;k++){var a=avail[k];if(!taken[a]&&classify(a)===v.medium){var score=(v.speed===speed(a)?100:0)+ (speed(a)>=v.speed?10:0);if(score>best){best=score;name=a;}}}}
        if(name===null)return null; taken[name]=true;mapped[v.id]=name;
      }return mapped;
    }
    for(i=0;i<plan.nodes.length;i++) {var s=plan.nodes[i],d=null,mapping=null;
      for(var j=0;j<s.models.length;j++){var model=s.models[j];if(catalog[model]===undefined)continue;var temp=ws.addDevice(catalog[model],model,s.position.x,s.position.y); if(!temp)continue;
        d=n.getDevice(temp);
        // PT PC-PT/Server-PT ship with a FastEthernet NIC; install the native Gigabit NIC when required.
        if((s.kind==='pc'||s.kind==='server')&&s.ports.some(function(p){return p.medium==='Copper'&&p.speed>=1000;})){
          var root=d.getRootModule();if(root.getSlotCount()>0&&root.getSlotTypeAt(0)===7){d.setPower(false);root.removeModuleAt(0);check(root.addModuleAt('PT-HOST-NM-1CGE',0),s.name+': Gigabit module not available');d.setPower(true);}
        }
        if(s.kind==='phone'){var phoneRoot=d.getRootModule().getModuleAt(0);check(phoneRoot&&phoneRoot.getSlotTypeAt(0)===11,s.name+': no phone power slot');if(!phoneRoot.getModuleAt(0))check(phoneRoot.addModuleAt('IP_PHONE_POWER_ADAPTER',0),s.name+': no power adapter');}
        mapping=mapPorts(d,s);if(mapping!==null){break;}ws.removeDevice(temp);d=null;}
      check(d&&mapping,s.name+': no installed equivalent with enough compatible ports');d.setName(s.name);check(d.getName()===s.name,'Device rename failed: '+s.name);
      d.moveToLocationCentered(s.position.x,s.position.y);devices[s.id]=d;ports[s.id]=mapping;kinds[s.id]=s.kind;
      report.push(s.name+' -> '+d.getModel()+' '+JSON.stringify(mapping));for(var w=0;w<s.ports.length;w++){var source=s.ports[w],target=mapping[source.id];if(source.medium==='Copper'&&source.speed>speed(target))report.push('SPEED DOWNGRADE: '+s.name+' '+source.name+' -> '+target);}
    }
    // Newly added IOS devices may still be booting; finish boot before running CLI.
    for(i=0;i<plan.nodes.length;i++){var bootNode=plan.nodes[i],bootDevice=devices[bootNode.id];if(bootNode.kind==='router'||bootNode.kind==='switch'){if(bootDevice.isBooting())bootDevice.skipBoot();check(!bootDevice.isBooting(),'IOS is still booting: '+bootNode.name);}}
    // Real native links, with explicit wiring where configured. AUTO uses documented Cisco AUTO.
    for(i=0;i<plan.links.length;i++){var l=plan.links[i],a=l.ends[0],b=l.ends[1],type={Copper:8107,Fiber:8103,Serial:8106,Console:8108}[l.medium];if(l.medium==='Copper'){if(l.wiring==='StraightThrough')type=8100;if(l.wiring==='Crossover')type=8101;if(l.wiring==='Auto'){var mdiX=function(end){return kinds[end[0]]==='switch'||kinds[end[0]]==='hub'||(kinds[end[0]]==='phone'&&ports[end[0]][end[1]]==='PC');};type=mdiX(a)===mdiX(b)?8101:8100;}}
      check(ws.createLink(devices[a[0]].getName(),ports[a[0]][a[1]],devices[b[0]].getName(),ports[b[0]][b[1]],type),'Link failed: '+JSON.stringify(l));check(devices[a[0]].getPort(ports[a[0]][a[1]]).getLink().getConnectionType()===type,'Cable type mismatch');}
    check(n.getLinkCount()===plan.links.length,'Link count mismatch');
    for(i=0;i<plan.nodes.length;i++){s=plan.nodes[i];d=devices[s.id];var c=s.config,pmap=ports[s.id],isCisco=s.kind==='router'||s.kind==='switch';
      function go(command){cmd(d,command,'global');}function sub(command){cmd(d,command,'');}
      if(c.device_hostname&&isCisco)go('hostname '+c.device_hostname);
      if(c.host_ipv4||c.host_gateway||c.host_dns||c.dhcp_client){var p=d.getPort(pmap[0]);if(c.host_ipv4){p.setIpSubnetMask(c.host_ipv4.address,mask(c.host_ipv4.prefix));check(p.getIpAddress()===c.host_ipv4.address,'Host IP mismatch: '+s.name);}if(c.host_gateway)p.setDefaultGateway(c.host_gateway);if(c.host_dns)p.setDnsServerIp(c.host_dns);if(c.dhcp_client&&s.kind!=='phone'){p.setDhcpClientFlag(true);check(p.isDhcpClientOn(),'DHCP client flag mismatch: '+s.name);}}
      keys(c.interface_ipv4).forEach(function(k){var ip=c.interface_ipv4[k],p=d.getPort(pmap[k]);p.setIpSubnetMask(ip.address,mask(ip.prefix));p.setPower(true);check(p.getIpAddress()===ip.address,'Interface IP mismatch: '+s.name+' '+pmap[k]);});
      (c.static_routes||[]).forEach(function(r){check(r.next_hop&&keys(r).every(function(k){return k==='destination'||k==='next_hop';}),'Unsupported route representation');go('ip route '+r.destination.address+' '+mask(r.destination.prefix)+' '+r.next_hop);});
      if(c.switch_vlan){var v=c.switch_vlan;check(keys(v).every(function(k){return ['registry','ports','voice_ports'].indexOf(k)>=0;}),'Unsupported VLAN setting');keys(v.registry).forEach(function(k){go('vlan '+k);sub('name '+v.registry[k]);sub('exit');});
        keys(v.ports).forEach(function(k){var x=v.ports[k];go('interface '+pmap[k]);if(x.Access){sub('switchport mode access');sub('switchport access vlan '+x.Access.id);}else if(x.Trunk){sub('switchport mode trunk');sub('switchport trunk native vlan '+x.Trunk.native);if(x.Trunk.allowed.Only)sub('switchport trunk allowed vlan '+x.Trunk.allowed.Only.join(','));else check(x.Trunk.allowed==='All','Unsupported trunk VLAN policy');}else throw 'Unsupported switch port mode';sub('exit');});
        keys(v.voice_ports).forEach(function(k){go('interface '+pmap[k]);sub('switchport mode access');sub('switchport voice vlan '+v.voice_ports[k]);sub('exit');});}
      keys(c.dhcp_pools).forEach(function(k){var pool=c.dhcp_pools[k];check(s.kind==='server','Legacy router per-port DHCP must use a named pool');check(!(pool.exclusions||[]).length&&!(pool.reservations||[]).length,'Unsupported server DHCP exclusion/reservation');var proc=d.getProcess('DhcpServerMain').getDhcpServerProcessByPortName(pmap[k]);while(proc.getPoolCount()>0){var initial=proc.getPoolAt(0).getDhcpPoolName();proc.removePool(initial);check(proc.getPoolCount()===0,'Default DHCP pool could not be removed');}var name='serverPool';proc.addNewPool(name,pool.gateway||'0.0.0.0',pool.dns||'0.0.0.0',pool.start,mask(pool.prefix),pool.slots,pool.tftp_server||'0.0.0.0','0.0.0.0');proc.setEnable(true);var read=proc.getPool(name);check(read.getStartIp()===pool.start&&read.getMaxUsers()===pool.slots&&read.getSubnetMask()===mask(pool.prefix)&&read.getDefaultRouter()===(pool.gateway||'0.0.0.0')&&read.getTftpAddress()===(pool.tftp_server||'0.0.0.0'),'DHCP pool mismatch '+s.name);});
      if(c.router_dhcp){var rd=c.router_dhcp;check(!(rd.reservations||[]).length,'DHCP reservations not supported');(rd.exclusions||[]).forEach(function(x){go('ip dhcp excluded-address '+x[0]+' '+x[1]);});(rd.pools||[]).forEach(function(entry){var k=entry[0],p=entry[1];go('ip dhcp pool '+k);sub('network '+p.network+' '+mask(p.prefix));if(p.gateway)sub('default-router '+p.gateway);if(p.dns)sub('dns-server '+p.dns);if(p.tftp_server)sub('option 150 ip '+p.tftp_server);sub('exit');});}
      keys(c.dhcp_relay).forEach(function(k){var r=c.dhcp_relay[k];check(r&&typeof r.server==='string','Unsupported relay representation');go('interface '+pmap[k]);sub('ip helper-address '+r.server);sub('exit');});
      if(c.voip){var v=c.voip.settings;go('telephony-service');sub('max-ephones '+v.max_ephones);sub('max-dn '+v.max_dn);sub('ip source-address '+v.source+' port '+v.port);if(v.auto_assign)sub('auto assign '+v.auto_assign[0]+' to '+v.auto_assign[1]);sub('exit');(v.numbers||[]).forEach(function(x){go('ephone-dn '+x[0]);sub('number '+x[1]);sub('exit');});(v.peers||[]).forEach(function(x){go('dial-peer voice '+x[0]+' voip');sub('destination-pattern '+x[1].pattern);sub('session target ipv4:'+x[1].target);sub('exit');});}
      (c.disabled_ports||[]).forEach(function(k){d.getPort(pmap[k]).setPower(false);});
    }
    return 'Imported '+plan.nodes.length+' devices and '+plan.links.length+' links. Wait for Cisco STP/phone boot, renew DHCP if necessary, then Save As .pkt.\n'+report.join('\n');
}
