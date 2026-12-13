// plugins/ftp_banner_check.mjs
// Real plugin to connect to an FTP server (port 21) and parse the banner for program name, version, and OS hints.
// Handles banners like "220 bftpd 1.6.6 at 192.168.1.1 ready." and Pure-FTPd multi-line banners.
// Returns { up: boolean, program: string, version: string, os: string|null, data: [{ probe_protocol, probe_port, probe_info, response_banner }] }.

import net from 'node:net';

const DEBUG = /^(1|true|yes|on)$/i.test(String(process.env.DEBUG_MODE || process.env.FTP_DEBUG || ''));
function dlog(...a) { if (DEBUG) console.log('[ftp-banner-check]', ...a); }

export default {
  id: '004',
  name: 'FTP Banner Check',
  description: 'Connects to FTP server on port 21 and retrieves the program name, version, and OS from the banner.',
  priority: 40,
  requirements: { host: "up", tcp_open: [21] },
  protocols: ['tcp'],
  ports: [21],
  async run(host, port = 21) {
    const anonEnabled = /^(1|true|yes|on)$/i.test(String(process.env.FTP_CHECK_ANON || ''));
    dlog(`Running FTP Banner Check on ${host}:${port} (anon=${anonEnabled})`);
    return new Promise((resolve) => {
      const socket = new net.Socket();
      let banner = '';
      let up = false;
      let anonState = 'banner'; // banner | send-user | send-pass | done
      // 1.3.0 (s3): null unless MEASURED; anonTested is true when it was, else the reason it was not.
      let anonymousLogin = null;
      let anonTested = anonEnabled ? 'no-answer' : 'opt-in-off';
      let bannerCollected = false;
      let resolved = false;
      const safeResolve = (value) => { if (resolved) return; resolved = true; resolve(value); };

      socket.setTimeout(5000); // 5-second timeout

      socket.on('connect', () => {
        up = true; // Host is up if connection succeeds
        dlog(`Connected to ${host}:${port}`);
      });

      function finalizeBanner() {
        const bannerTrimmed = banner.trim();
        let program = 'Unknown';
        let version = 'Unknown';
        let os = null;
        let probe_info = 'No recognizable FTP banner';

        // (di): the version may carry a letter suffix glued to it (ProFTPD 1.3.4b, 1.3.5e, 1.3.6rc4); it stays in
        // `version` as observed and utils/cpe.mjs parseVersion splits it into the CPE version and update fields.
        // The suffix must end the token: "1.3.4bServer" and "1.3.4-b" stay unrecognised.
        const singleLineMatch = bannerTrimmed.match(/220[- ]?([a-zA-Z0-9]+)\s+([0-9.]+(?:[a-z]{1,2}\d*)?)(?:\s+.*)?$/i) ||
                               bannerTrimmed.match(/220[- ]?\((.*?)\s+([0-9.]+)\)/i);
        const pureFtpdMatch = bannerTrimmed.match(/220[-]+ Welcome to ([a-zA-Z0-9-]+)(?:\s+\[.*?\])?[- ]+/i);

        if (singleLineMatch) {
          program = singleLineMatch[1] || 'Unknown';
          version = singleLineMatch[2] || 'Unknown';
          probe_info = `Detected FTP server: ${program} ${version}`;
          dlog(`Parsed banner: program=${program}, version=${version}`);
        } else if (pureFtpdMatch) {
          program = pureFtpdMatch[1] || 'Unknown';
          probe_info = `Detected FTP server: ${program} (version not specified in banner)`;
          dlog(`Parsed banner: program=${program}, version=Unknown`);
        }

        if (bannerTrimmed.toLowerCase().includes('unix') || program.toLowerCase().includes('pure-ftpd') || program.toLowerCase().includes('vsftpd') || program.toLowerCase().includes('bftpd')) {
          os = 'Linux';
          dlog(`OS detected: ${os} from banner or program`);
        } else if (bannerTrimmed.toLowerCase().includes('windows') || program.toLowerCase().includes('filezilla')) {
          os = 'Windows';
          dlog(`OS detected: ${os} from banner or program`);
        }

        return { bannerTrimmed, program, version, os, probe_info };
      }

      function buildResult(parsed) {
        const evidenceRows = [{
          probe_protocol: 'tcp',
          probe_port: port,
          probe_info: parsed.probe_info,
          response_banner: parsed.bannerTrimmed || null
        }];

        if (anonEnabled && anonymousLogin === true) {
          evidenceRows.push({
            probe_protocol: 'tcp',
            probe_port: port,
            probe_info: 'SECURITY FINDING: Anonymous FTP login permitted',
            response_banner: parsed.bannerTrimmed || null
          });
        }

        const result = {
          up,
          program: parsed.program,
          version: parsed.version,
          os: parsed.os,
          data: evidenceRows
        };

        result.anonymousLogin = anonymousLogin;
        result.anonymousLoginTested = anonTested;

        dlog(`FTP Banner Check result: up=${up}, program=${parsed.program}, version=${parsed.version}, os=${parsed.os}, anonymousLogin=${anonymousLogin}, banner=${parsed.bannerTrimmed || 'none'}`);
        return result;
      }

      const MAX_BANNER = 65536;
      socket.on('data', (data) => {
        const chunk = data.toString();

        if (anonState === 'banner') {
          if (banner.length > MAX_BANNER) { socket.destroy(); return; }
          banner += chunk;
          if (bannerCollected) return; // already scheduled
          bannerCollected = true;
          // Collect banner for up to 1 second to handle multi-line banners like Pure-FTPd
          setTimeout(() => {
            if (anonEnabled && banner.trim().startsWith('220')) {
              anonState = 'send-user';
              dlog('Starting anonymous login check');
              socket.write('USER anonymous\r\n');
              // Set a separate timeout for the anonymous check
              setTimeout(() => {
                if (anonState !== 'done') {
                  dlog('Anonymous login check timed out');
                  anonState = 'done';
                  socket.end();
                }
              }, 3000);
            } else {
              socket.end();
            }
          }, 1000);
        } else if (anonState === 'send-user') {
          const response = chunk.trim();
          dlog(`Anon USER response: ${response}`);
          if (response.startsWith('331')) {
            anonState = 'send-pass';
            socket.write('PASS anonymous@audit.local\r\n');
          } else if (response.startsWith('230')) {
            // Logged in without password
            anonymousLogin = true;
            anonTested = true;
            anonState = 'done';
            socket.end();
          } else {
            // The server answered USER with something else — a refusal it made, so a measurement
            anonymousLogin = false;
            anonTested = true;
            anonState = 'done';
            socket.end();
          }
        } else if (anonState === 'send-pass') {
          const response = chunk.trim();
          dlog(`Anon PASS response: ${response}`);
          // 230 = accepted; 530/421 or anything else the server answered = refused. Either is a measurement.
          anonymousLogin = response.startsWith('230');
          anonTested = true;
          anonState = 'done';
          socket.end();
        }
      });

      socket.on('end', () => {
        const parsed = finalizeBanner();
        safeResolve(buildResult(parsed));
      });

      socket.on('timeout', () => {
        socket.destroy();
        dlog(`FTP connection to ${host}:${port} timed out`);
        safeResolve({
          up: false,
          program: 'Unknown',
          version: 'Unknown',
          os: null,
          anonymousLogin: null,
          anonymousLoginTested: anonTested,
          data: [{
            probe_protocol: 'tcp',
            probe_port: port,
            probe_info: 'Connection timed out',
            response_banner: null
          }]
        });
      });

      socket.on('error', (err) => {
        socket.destroy();
        let probe_info = `Connection error: ${err.message}`;
        if (err.code === 'ECONNREFUSED') {
          up = true; // Host is up but port is closed
          probe_info = 'Connection refused - host up, FTP port closed';
          dlog(`FTP connection to ${host}:${port} refused - host up`);
        } else {
          dlog(`FTP connection error to ${host}:${port}: ${err.message}`);
        }
        safeResolve({
          up,
          program: 'Unknown',
          version: 'Unknown',
          os: null,
          anonymousLogin: null,
          anonymousLoginTested: anonTested,
          data: [{
            probe_protocol: 'tcp',
            probe_port: port,
            probe_info,
            response_banner: null
          }]
        });
      });

      dlog(`Attempting TCP connection to ${host}:${port}`);
      socket.connect(port, host);
    });
  }
};

// Plug-and-play adapter for the concluder
import { statusFrom } from '../utils/conclusion_utils.mjs';

export async function conclude({ host, result }) {
  const rows = Array.isArray(result?.data) ? result.data : [];
  // Prefer first meaningful row
  const r = rows.find(x => x && (x.probe_port != null)) || rows[0] || {};
  const info = r?.probe_info || null;
  const banner = r?.response_banner || null;

  // Derive status (G2, architect ruling v495): a banner reads `open` before any text is read — it is the scanned host's
  // words, and `info` can carry them too ("Detected FTP server: <program> <version>"), but only beside a banner. Only the
  // plugin's own refusal text in `info` reads `closed`. NOT `result.up`: this plugin sets it on ECONNREFUSED.
  let status = statusFrom({ info, banner });
  if (status === 'unknown' && result?.up === true && banner) status = 'open';

  const record = {
    port: Number(r?.probe_port ?? 21),
    protocol: String(r?.probe_protocol || 'tcp'),
    service: 'ftp',
    program: result?.program || 'Unknown',
    version: result?.version || 'Unknown',
    status,
    info,
    banner,
    source: 'ftp',
    evidence: rows,
    authoritative: true
  };

  // 1.3.0 (s3): the result and its tested state, on every FTP record — null with no state is a result an earlier release
  // wrote, which did not record whether the check ran.
  record.anonymousLogin = result?.anonymousLogin ?? null;
  record.anonymousLoginTested = result?.anonymousLoginTested ?? null;

  return [record];
}

export const authoritativePorts = new Set(['tcp:21']);
