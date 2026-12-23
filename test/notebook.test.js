// The Colab notebook cannot run here, so check what has broken or could cost money: valid cells, the limits, and steps that stop on failure.
const fs = require('fs'), path = require('path'), assert = require('assert');
const read = f => fs.readFileSync(path.join(__dirname, '../notebooks', f), 'utf8');
const nb = JSON.parse(read('train-scam-model.ipynb')), py = read('train_scam_model.py');
const code = nb.cells.filter(c => c.cell_type === 'code');
assert(code.length && code.every(c => !c.outputs.length && c.execution_count === null), 'saved without outputs');
const src = code.map(c => c.source.join('')).join('\n');
assert.equal(nb.metadata.accelerator, 'GPU'); assert.equal(nb.metadata.colab.gpuType, 'T4');
assert(/time\.sleep\(45 \* 60\)/.test(src) && /--minutes 25\b/.test(src), 'time limits are in place');
assert(/runtime\.unassign\(\)\s*$/.test(src), 'the machine is always given back at the end');
assert(!/^[!%]/m.test(src), 'no shell shortcuts: a failed one does not stop the notebook');
assert(/'T4' not in gpu/.test(py), 'bigger GPUs are refused');
assert(/'--tokenizer', default='FacebookAI\/xlm-roberta-base'/.test(py), 'the vocabulary loads without protobuf (Colab has an older one)');
console.log('✓ Colab notebook: limits in place, stops at the first failed step');
