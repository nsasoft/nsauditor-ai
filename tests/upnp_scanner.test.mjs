// tests/upnp_scanner.test.mjs
import './helpers/no_ssdp_egress.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { installDestinationDouble } from './helpers/destination_double.mjs';

function makeUpnpFake() {
  const devices = [
    {
      address: '192.168.1.24',
      headers: {
        '$': 'HTTP/1.1 200 OK',
        'CACHE-CONTROL': 'max-age=600',
        'LOCATION': 'http://192.168.1.24:1990/WFADevice.xml',
        'SERVER': 'POSIX UPnP/1.0 UPnP Stack/7.14.170.1708',
        'ST': 'upnp:rootdevice',
        'USN': 'uuid:4394656a-2942-211a-3017-615a2a38c40f::upnp:rootdevice'
      },
      descriptionXML: '<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device><friendlyName>WFADevice</friendlyName></device></root>'
    },
    {
      address: '192.168.1.88', 
      headers: {
        '$': 'HTTP/1.1 200 OK',
        'CACHE-CONTROL': 'max-age=600',
        'LOCATION': 'http://192.168.1.88:5000/Public_UPNP_gatedesc.xml',
        'SERVER': 'Linux/2.6.12, UPnP/1.0, NETGEAR-UPNP/1.0',
        'ST': 'upnp:rootdevice',
        'USN': 'uuid:d1c05e1b-d45c-89c6-3be8-6c218ca74e15::upnp:rootdevice'
      }
    }
  ];

  // The fake keeps node-upnp-utils' OWN contract: the window is `wait`, whole seconds 1..120, and
  // anything else is refused as the library refuses it. It used to take `({ timeout })` and sleep on
  // it — the plugin's shape, not the library's — which is how a call the library ignores survived.
  return {
    discover: async ({ wait }) => {
      if (typeof wait !== 'number' || wait % 1 !== 0 || wait < 1 || wait > 120) {
        throw new Error('The `wait` must be an itenger in the range of 1 to 120.');
      }
      await new Promise(resolve => setTimeout(resolve, 5));
      return devices;
    }
  };
}

test('UPnP Scanner: non-local target is skipped quickly', async () => {
  const { default: upnpScanner } = await import('../plugins/upnp_scanner.mjs');
  const out = await upnpScanner.run('8.8.8.8', 1900, {});
  
  assert.equal(out.up, false);
  assert.equal(out.program, 'UPnP/SSDP');
  assert.equal(Array.isArray(out.data), true);
  assert.ok(out.data.some(r => /Non-local target/i.test(String(r.probe_info))));
});

test('UPnP Scanner: matches target host IP and records rows', async () => {
  // Set up mock before importing the plugin
  process.env.UPNP_TEST_FAKE = '1';
  process.env.DEBUG_MODE = '1'; 
  process.env.UPNP_INCLUDE_NON_MATCHED = '1';
  globalThis.__upnpFakeFactory = () => makeUpnpFake();
  // The device descriptions are answered HERE: until 1.3.0 the plugin used node-fetch with no seam and
  // this leg made a real HTTP GET to 192.168.1.24:1990 and 192.168.1.88:5000 on whatever LAN ran it. Since
  // 028 sends through utils/target_http.mjs (EE Z-1 item 5) a fetch stub no longer reaches it: the suite's ONE
  // destination double routes each device's address and port to a listener this leg opened, and refuses
  // anything else before a socket opens.
  const XML = '<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device><friendlyName>WFADevice</friendlyName></device></root>';
  const listeners = [];
  for (let i = 0; i < 2; i++) {
    const srv = http.createServer((q, r) => { r.writeHead(200, { 'content-type': 'text/xml' }); r.end(XML); });
    await new Promise((ok) => srv.listen(0, '127.0.0.1', ok));
    listeners.push(srv);
  }
  const routes = { '192.168.1.24:1990': listeners[0].address().port, '192.168.1.88:5000': listeners[1].address().port };
  const d = installDestinationDouble({ routes });

  const { default: upnpScanner } = await import('../plugins/upnp_scanner.mjs');
  let out;
  try {
    out = await upnpScanner.run('192.168.1.24', 1900, { timeoutMs: 200 });
  } finally {
    d.restore();
    for (const srv of listeners) { srv.closeAllConnections?.(); srv.close(); }
  }
  assert.deepEqual(d.asked.map((a) => `${a.host}:${a.port}`).sort(), ['192.168.1.24:1990', '192.168.1.88:5000'],
    'each description is asked for once, from its own device, and only through the double');

  // Enhanced debugging output
  console.log('Raw scanner output:', JSON.stringify(out, null, 2));
  
  if (out.data) {
    console.log('\nAnalyzing each row:');
    out.data.forEach((row, i) => {
      console.log(`\nRow ${i + 1}:`, {
        probe_info: row.probe_info,
        os: row.os,
        osVersion: row.osVersion,
        response_banner: row.response_banner ? JSON.parse(row.response_banner) : null
      });
    });
  }

  // Basic scan result assertions
  assert.equal(out.program, 'UPnP/SSDP');
  assert.equal(out.type, 'upnp');
  assert.equal(Array.isArray(out.data), true);
  assert.ok(out.data.length >= 1, 'should record at least one UPnP row');

  // More flexible match verification
  const hasMatch = out.data.some(row => {
    const probeInfo = String(row.probe_info || '');
    const banner = row.response_banner ? JSON.parse(row.response_banner) : {};
    
    const checks = {
      hasTargetIP: probeInfo.includes('192.168.1.24'),
      hasMatchedText: /matched host/i.test(probeInfo),
      hasBannerMatch: banner.address === '192.168.1.24',
      hasLocationMatch: banner.headers?.LOCATION?.includes('192.168.1.24')
    };
    
    console.log('\nMatch criteria for row:', checks);
    
    return checks.hasTargetIP || checks.hasMatchedText || 
           checks.hasBannerMatch || checks.hasLocationMatch;
  });

  assert.ok(hasMatch, 'should find target IP 192.168.1.24 in results');

  // Verify POSIX device detection
  const posixDevice = out.data.find(r => {
    const banner = r.response_banner ? JSON.parse(r.response_banner) : {};
    return r.os === 'POSIX' || banner.headers?.SERVER?.includes('POSIX');
  });
  
  assert.ok(posixDevice, 'should detect POSIX device');

  // Service status check
  assert.equal(out.up, true, 'UPnP service should be detected as up');

  // Clean up test environment
  delete process.env.UPNP_TEST_FAKE;
  delete process.env.DEBUG_MODE;
  delete process.env.UPNP_INCLUDE_NON_MATCHED;
  delete globalThis.__upnpFakeFactory;
});