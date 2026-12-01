const VALID_KEY_ALGOS = new Set([
  'ssh-ed25519',
  'ssh-rsa',
  'ecdsa-sha2-nistp256',
  'ecdsa-sha2-nistp384',
  'ecdsa-sha2-nistp521',
  'sk-ssh-ed25519@openssh.com',
  'sk-ecdsa-sha2-nistp256@openssh.com'
]);

function sha256Fallback(bytes) {
  const K = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
  ];
  let H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  const len = bytes.length;
  const bitLen = len * 8;
  const padLen = ((len + 9 + 63) & ~63);
  const buf = new Uint8Array(padLen);
  buf.set(bytes);
  buf[len] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);
  dv.setUint32(padLen - 4, bitLen >>> 0, false);

  const W = new Uint32Array(64);
  for (let i = 0; i < padLen; i += 64) {
    for (let t = 0; t < 16; t++) W[t] = dv.getUint32(i + t * 4, false);
    for (let t = 16; t < 64; t++) {
      const s0 = ((W[t-15] >>> 7) | (W[t-15] << 25)) ^ ((W[t-15] >>> 18) | (W[t-15] << 14)) ^ (W[t-15] >>> 3);
      const s1 = ((W[t-2] >>> 17) | (W[t-2] << 15)) ^ ((W[t-2] >>> 19) | (W[t-2] << 13)) ^ (W[t-2] >>> 10);
      W[t] = (W[t-16] + s0 + W[t-7] + s1) >>> 0;
    }
    let [a,b,c,d,e,f,g,h] = H;
    for (let t = 0; t < 64; t++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + K[t] + W[t]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + temp1) >>> 0;
      d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
    }
    H = [
      (H[0]+a)>>>0,(H[1]+b)>>>0,(H[2]+c)>>>0,(H[3]+d)>>>0,
      (H[4]+e)>>>0,(H[5]+f)>>>0,(H[6]+g)>>>0,(H[7]+h)>>>0
    ];
  }
  const out = new Uint8Array(32);
  const outDv = new DataView(out.buffer);
  H.forEach((v, idx) => outDv.setUint32(idx * 4, v, false));
  return out;
}

function bytesToBase64NoPad(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/=+$/, '');
}

async function digestSha256(bytes) {
  if (window.crypto && window.crypto.subtle) {
    const ab = await window.crypto.subtle.digest('SHA-256', bytes);
    return new Uint8Array(ab);
  }
  return sha256Fallback(bytes);
}

export async function parseSshKeysAsync(rawText) {
  const lines = String(rawText || '').split(/\r?\n/).map(s => s.trim()).filter(Boolean);
  const out = [];

  for (const line of lines) {
    if (/BEGIN [A-Z0-9 ]*PRIVATE KEY/i.test(line)) {
      out.push({ status: 'err', message: '检测到私钥内容，已阻断！请仅粘贴 .pub 公钥' });
      continue;
    }
    if (/command\s*=|exit\s+142/i.test(line)) {
      out.push({ status: 'warn', message: '检测到云镜像受限 command= / exit 142 前缀，请仅保留公钥主体' });
      continue;
    }
    const parts = line.split(/\s+/);
    if (parts.length < 2 || !VALID_KEY_ALGOS.has(parts[0])) {
      out.push({ status: 'err', message: `不支持的公钥前缀: ${parts[0] || '(空)'}` });
      continue;
    }
    try {
      const bin = atob(parts[1]);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      if (bytes.length < 4) throw new Error('truncated');
      const dv = new DataView(bytes.buffer);
      const algoLen = dv.getUint32(0, false);
      if (algoLen === 0 || 4 + algoLen > bytes.length) throw new Error('bad header');
      const wireAlgo = new TextDecoder().decode(bytes.slice(4, 4 + algoLen));
      if (wireAlgo !== parts[0]) {
        out.push({ status: 'err', message: `公钥头不匹配: ${parts[0]} != ${wireAlgo}` });
        continue;
      }
      const digest = await digestSha256(bytes);
      out.push({
        status: 'ok',
        algo: parts[0],
        fingerprint: 'SHA256:' + bytesToBase64NoPad(digest),
        comment: parts.slice(2).join(' ') || '无备注',
        raw: line
      });
    } catch {
      out.push({ status: 'err', message: 'Base64 或 OpenSSH 二进制头解析失败，公钥可能不完整' });
    }
  }
  return out;
}
