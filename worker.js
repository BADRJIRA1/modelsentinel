// Runs the Python analysis in the visitor's browser, off the main thread. Repository content is only read.
const PYODIDE = 'https://cdn.jsdelivr.net/pyodide/v0.29.3/full/';
const MODULES = ['config', 'analyzer', 'deps', 'hub', 'browser'];
const PARALLEL = 12;
let python;

const progress = text => postMessage({ progress: text });

async function boot() {
  importScripts(PYODIDE + 'pyodide.js');
  const [pyodide, ...sources] = await Promise.all([
    loadPyodide({ indexURL: PYODIDE }),
    ...MODULES.map(async name => {
      const response = await fetch(name + '.py', { cache: 'no-cache' });
      if (!response.ok) throw Error(`${name}.py is missing`);
      return response.text();
    })
  ]);
  MODULES.forEach((name, i) => pyodide.FS.writeFile(`/home/pyodide/${name}.py`, sources[i]));
  return pyodide.pyimport('browser');
}

async function readRange(url, first, last) {
  const response = await fetch(url, {
    headers: { Range: `bytes=${first}-${last}` }, credentials: 'omit', signal: AbortSignal.timeout(20000)
  });
  if (response.status !== 206) {
    await response.body?.cancel();
    throw Error('no partial content');
  }
  const data = new Uint8Array(await response.arrayBuffer());
  if (data.length !== last - first + 1) throw Error('short read');
  return data;
}

// First block of a file, or the whole header when a safetensors header is longer than that.
async function readStart({ url, fileSize }, blockSize, limit) {
  const start = await readRange(url, 0, Math.min(fileSize, blockSize) - 1);
  if (!url.toLowerCase().endsWith('.safetensors') || start.length < 8) return start;
  const header = 8 + Number(new DataView(start.buffer).getBigUint64(0, true));
  // Whole blocks, because that is how the Python reader asks for them.
  const wanted = Math.min(fileSize, Math.ceil(header / blockSize) * blockSize);
  if (wanted <= start.length || wanted > limit) return start;
  const all = new Uint8Array(wanted);
  all.set(start);
  all.set(await readRange(url, start.length, wanted - 1), start.length);
  return all;
}

// A block that fails to download is simply requested again by the Python code, which reports the error.
async function prefetch({ blocks, blockSize, limit }) {
  let next = 0, done = 0;
  await Promise.all(Array.from({ length: PARALLEL }, async () => {
    while (next < blocks.length) {
      const block = blocks[next++];
      try {
        const start = await readStart(block, blockSize, limit);
        python.store(block.url, 0, start);
        // PyTorch archives are zip files ("PK"), whose index is at the end.
        if (start[0] === 0x50 && start[1] === 0x4b && block.fileSize > start.length) {
          const offset = Math.max(0, block.fileSize - blockSize);
          python.store(block.url, offset, await readRange(block.url, offset, block.fileSize - 1));
        }
      } catch { /* see above */ }
      if (++done % 10 === 0) progress(`Reading files… ${done} / ${blocks.length}`);
    }
  }));
}

onmessage = async ({ data: { repo } }) => {
  try {
    if (!python) {
      progress('Loading the analysis engine… (first scan only)');
      python = await boot();
    }
    progress('Listing repository files…');
    const plan = JSON.parse(python.plan(repo));
    if (plan.error) return postMessage({ result: plan });
    await prefetch(plan);
    progress('Analysing file contents…');
    postMessage({ result: JSON.parse(python.finish()) });
  } catch (error) {
    postMessage({ failure: String(error?.message || error).trim().split('\n').pop().slice(0, 200) });
  }
};
