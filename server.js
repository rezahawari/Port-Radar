const express = require('express');
const { exec } = require('child_process');
const fs = require('fs').promises;
const util = require('util');
const path = require('path');

const execAsync = util.promisify(exec);
const app = express();
const PORT = process.env.PORT || 8787;
const HOST_PROC = process.env.HOST_PROC || '/host/proc';

function parseHexIp(hexIp, isIpv6) {
  if (!isIpv6) {
    // Little-endian 32-bit hex di /proc/net/tcp
    const bytes = hexIp.match(/../g).reverse().map((b) => parseInt(b, 16));
    return bytes.join('.');
  }
  // IPv6 di /proc/net/tcp6 (4x 32-bit little-endian words)
  if (hexIp === '00000000000000000000000000000000') return '::';
  const words = hexIp.match(/.{8}/g) || [];
  const parts = [];
  for (const w of words) {
    const bytes = w.match(/../g).reverse();
    parts.push(`${bytes[0]}${bytes[1]}`, `${bytes[2]}${bytes[3]}`);
  }
  return parts.join(':').replace(/^0000:/, '');
}

async function mapInodeToProcess() {
  const inodeMap = new Map();
  const procBase = await fs.stat(HOST_PROC).then(() => HOST_PROC).catch(() => '/proc');

  try {
    const entries = await fs.readdir(procBase);
    for (const entry of entries) {
      if (!/^\d+$/.test(entry)) continue;
      const pid = entry;
      let comm = 'unknown';
      try {
        comm = (await fs.readFile(path.join(procBase, pid, 'comm'), 'utf8')).trim();
      } catch {
        continue;
      }

      let fds;
      try {
        fds = await fs.readdir(path.join(procBase, pid, 'fd'));
      } catch {
        continue;
      }

      for (const fd of fds) {
        try {
          const link = await fs.readlink(path.join(procBase, pid, 'fd', fd));
          const m = link.match(/^socket:\[(\d+)\]$/);
          if (m && !inodeMap.has(m[1])) {
            inodeMap.set(m[1], { processName: comm, pid });
          }
        } catch {
          // Abaikan fd yang tidak bisa dibaca
        }
      }
    }
  } catch {
    // Abaikan jika gagal membaca proc
  }

  return inodeMap;
}

async function parseProcNetFile(filePath, proto, isIpv6, inodeMap) {
  const results = [];
  try {
    const content = await fs.readFile(filePath, 'utf8');
    const lines = content.trim().split('\n').slice(1);

    for (const line of lines) {
      const cols = line.trim().split(/\s+/);
      if (cols.length < 10) continue;

      const stateHex = cols[3];
      // TCP LISTEN = 0A; UDP = 07 (UNCONN/LISTEN)
      const isTcpListen = !proto.startsWith('UDP') && stateHex === '0A';
      const isUdpActive = proto.startsWith('UDP') && (stateHex === '07' || stateHex === '01');
      if (!isTcpListen && !isUdpActive) continue;

      const [ipHex, portHex] = cols[1].split(':');
      if (!ipHex || !portHex) continue;

      const bindIp = parseHexIp(ipHex, isIpv6);
      const port = parseInt(portHex, 16);
      if (isNaN(port)) continue;

      const inode = cols[9];
      const procInfo = inodeMap.get(inode) || { processName: 'kernel/docker', pid: '-' };

      results.push({
        proto,
        state: isTcpListen ? 'LISTEN' : 'UNCONN',
        bindIp,
        port,
        processName: procInfo.processName,
        pid: procInfo.pid,
        isPublic:
          bindIp === '0.0.0.0' ||
          bindIp === '::' ||
          bindIp === '[::]' ||
          bindIp === '0:0:0:0:0:0:0:0',
      });
    }
  } catch {
    // File tidak ada (misal IPv6 dinonaktifkan)
  }
  return results;
}

async function getDockerContainers() {
  try {
    const { stdout } = await execAsync(
      'docker ps --format "{{.ID}}|||{{.Names}}|||{{.Image}}|||{{.Ports}}|||{{.Status}}"'
    );
    return stdout
      .trim()
      .split('\n')
      .filter(Boolean)
      .map((line) => {
        const [id, name, image, ports, status] = line.split('|||');
        return { id, name, image, ports: ports || '-', status };
      });
  } catch {
    return [];
  }
}

async function getHostPorts() {
  try {
    // Masuk ke network namespace PID 1 (host) untuk melihat seluruh port aktif di server
    const { stdout } = await execAsync('nsenter -t 1 -n -- ss -tulpnH');
    const inodeMap = await mapInodeToProcess();

    return stdout
      .trim()
      .split('\n')
      .filter(Boolean)
      .map((line) => {
        const parts = line.trim().split(/\s+/);
        const proto = (parts[0] || 'TCP').toUpperCase();
        const state = parts[1] || 'LISTEN';
        const localAddr = parts[4] || '';
        const lastColon = localAddr.lastIndexOf(':');
        const bindIp = lastColon !== -1 ? localAddr.substring(0, lastColon) : '0.0.0.0';
        const port = lastColon !== -1 ? parseInt(localAddr.substring(lastColon + 1), 10) : 0;

        // Ambil info proses dari output ss jika ada, atau fallback ke inodeMap dari /host/proc
        const procRaw = parts.slice(6).join(' ');
        const procMatch = procRaw.match(/\("([^"]+)",pid=(\d+),fd=(\d+)\)/) ||
                        procRaw.match(/\("([^"]+)",pid=(\d+)/);

        let processName = procMatch ? procMatch[1] : 'unknown';
        let pid = procMatch ? procMatch[2] : '-';

        const inodeMatch = procRaw.match(/ino:(\d+)/);
        if (processName === 'unknown' && inodeMatch && inodeMap.has(inodeMatch[1])) {
          const mapped = inodeMap.get(inodeMatch[1]);
          processName = mapped.processName;
          pid = mapped.pid;
        }

        return {
          proto,
          state,
          bindIp,
          port,
          processName,
          pid,
          isPublic:
            bindIp === '0.0.0.0' ||
            bindIp === '::' ||
            bindIp === '[::]' ||
            bindIp === '*',
        };
      })
      .filter((item) => item.port > 0);
  } catch (err) {
    // Fallback ke /host/proc jika nsenter tidak diizinkan
    const procBase = await fs.stat(HOST_PROC).then(() => HOST_PROC).catch(() => null);
    if (procBase) {
      const inodeMap = await mapInodeToProcess();
      const sources = [
        parseProcNetFile(path.join(procBase, 'net/tcp'), 'TCP', false, inodeMap),
        parseProcNetFile(path.join(procBase, 'net/tcp6'), 'TCP6', true, inodeMap),
        parseProcNetFile(path.join(procBase, 'net/udp'), 'UDP', false, inodeMap),
        parseProcNetFile(path.join(procBase, 'net/udp6'), 'UDP6', true, inodeMap),
      ];
      const nested = await Promise.all(sources);
      return nested.flat();
    }
    throw new Error(`Gagal membaca port host: ${err.message}`);
  }
}

app.get('/api/ports', async (req, res) => {
  try {
    const [hostPorts, dockerContainers] = await Promise.all([
      getHostPorts(),
      getDockerContainers(),
    ]);

    const enrichedPorts = hostPorts.map((item) => {
      const matchedContainers = dockerContainers.filter((c) => {
        const regex = new RegExp(`(?:0\\.0\\.0\\.0|127\\.0\\.0\\.1|\\[::\\]|::):${item.port}->`);
        return regex.test(c.ports);
      });

      const isDocker =
        matchedContainers.length > 0 ||
        item.processName.includes('docker-proxy') ||
        item.processName.includes('containerd');

      return {
        ...item,
        source: isDocker ? 'Docker' : 'Host / Native',
        containers: matchedContainers.map((c) => ({
          name: c.name,
          image: c.image,
          ports: c.ports,
          status: c.status,
        })),
      };
    });

    enrichedPorts.sort((a, b) => a.port - b.port);

    res.json({
      updatedAt: new Date().toISOString(),
      totalListening: enrichedPorts.length,
      dockerCount: enrichedPorts.filter((p) => p.source === 'Docker').length,
      nativeCount: enrichedPorts.filter((p) => p.source === 'Host / Native').length,
      ports: enrichedPorts,
      allContainers: dockerContainers,
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`Server Port Radar berjalan di port ${PORT}`);
});
