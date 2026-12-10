const express = require('express');
const { exec } = require('child_process');
const util = require('util');
const path = require('path');

const execAsync = util.promisify(exec);
const app = express();
const PORT = process.env.PORT || 8787;

// Helper untuk membaca Docker containers & published ports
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
  } catch (err) {
    return [];
  }
}

// Helper untuk parsing output ss -tulpn dari host OS
async function getHostPorts() {
  try {
    const { stdout } = await execAsync('ss -tulpnH');
    const lines = stdout.trim().split('\n').filter(Boolean);
    const results = [];

    for (const line of lines) {
      const parts = line.trim().split(/\s+/);
      if (parts.length < 5) continue;

      const proto = parts[0].toUpperCase();
      const state = parts[1];
      const localAddr = parts[4];
      const processRaw = parts.slice(6).join(' ');

      // Ekstrak port dari alamat lokal (misal 0.0.0.0:8080 atau [::]:3000 atau 127.0.0.1:5432)
      const lastColon = localAddr.lastIndexOf(':');
      if (lastColon === -1) continue;

      const bindIp = localAddr.substring(0, lastColon);
      const port = parseInt(localAddr.substring(lastColon + 1), 10);
      if (isNaN(port)) continue;

      // Ekstrak nama proses & PID
      let processName = 'unknown';
      let pid = '-';
      const procMatch = processRaw.match(/\("([^"]+)",pid=(\d+)/);
      if (procMatch) {
        processName = procMatch[1];
        pid = procMatch[2];
      }

      results.push({
        proto,
        state,
        bindIp,
        port,
        processName,
        pid,
        isPublic: bindIp === '0.0.0.0' || bindIp === '::' || bindIp === '[::]' || bindIp === '*',
      });
    }

    return results;
  } catch (err) {
    throw new Error(`Gagal membaca soket host: ${err.message}`);
  }
}

app.get('/api/ports', async (req, res) => {
  try {
    const [hostPorts, dockerContainers] = await Promise.all([
      getHostPorts(),
      getDockerContainers(),
    ]);

    // Petakan port host ke container Docker jika cocok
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

    // Urutkan berdasarkan nomor port naik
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
