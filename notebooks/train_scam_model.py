"""Fine-tunes a small multilingual scam classifier and decides, on messages it never saw, whether it is worth shipping.

Run it from notebooks/train-scam-model.ipynb on Google Colab. Input is the JSON written by
`node test/bench/train-wording-model.js --export data.json`. Output: report.json and a quantized ONNX model.
Limits: it refuses expensive GPUs and stops training when --minutes is used up.
"""
import argparse, json, math, os, random, sys, time

ap = argparse.ArgumentParser()
ap.add_argument('--data', required=True)
ap.add_argument('--out', default='scam-model')
ap.add_argument('--base', default='microsoft/Multilingual-MiniLM-L12-H384')
# The base model uses XLM-RoBERTa's vocabulary but ships it only as a SentencePiece file. Converting that needs a protobuf newer than
# Colab's and crashed there. This is the same vocabulary (12,695 of 12,695 messages split identically) in a ready-to-load file.
ap.add_argument('--tokenizer', default='FacebookAI/xlm-roberta-base')
ap.add_argument('--epochs', type=int, default=5)
ap.add_argument('--batch', type=int, default=32)
ap.add_argument('--minutes', type=float, default=25, help='hard stop for training')
ap.add_argument('--allow-cpu', action='store_true', help='for a smoke test')
ap.add_argument('--limit', type=int, default=0, help='use only this many rows per set (smoke test)')
a = ap.parse_args()
START = time.time()

import torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer

if torch.cuda.is_available():
    gpu = torch.cuda.get_device_name(0)
    if 'T4' not in gpu:
        sys.exit(f'Stopped before spending anything more: this runtime has a {gpu}. Choose Runtime > Change runtime type > T4 GPU, which is the cheapest.')
    dev = 'cuda'
elif a.allow_cpu:
    gpu, dev = 'none (CPU smoke test)', 'cpu'
else:
    sys.exit('No GPU. Choose Runtime > Change runtime type > T4 GPU.')
print('GPU:', gpu)

random.seed(7); torch.manual_seed(7)
data = json.load(open(a.data, encoding='utf8'))
cut = lambda rows: rows[:a.limit] if a.limit else rows
if a.limit:
    random.shuffle(data['train'])
train, val, test = cut(data['train']), cut(data['validation']), {k: cut(v) for k, v in data['test'].items()}
tok = AutoTokenizer.from_pretrained(a.tokenizer)
model = AutoModelForSequenceClassification.from_pretrained(a.base, num_labels=2, id2label={0: 'ok', 1: 'scam'}, label2id={'ok': 0, 'scam': 1}, dtype=torch.float32).to(dev)

def batch(texts):
    return tok(texts, truncation=True, max_length=192, padding=True, return_tensors='pt').to(dev)

def scores(texts):
    model.eval(); out = []
    with torch.no_grad():
        for i in range(0, len(texts), 64):
            out += model(**batch(texts[i:i + 64])).logits.float().softmax(-1)[:, 1].tolist()
    return out

steps = a.epochs * math.ceil(len(train) / a.batch)
opt = torch.optim.AdamW(model.parameters(), lr=5e-5, weight_decay=0.01)
sched = torch.optim.lr_scheduler.LambdaLR(opt, lambda s: min((s + 1) / max(1, steps * 0.1), max(0.0, (steps - s) / max(1, steps * 0.9))))
amp = torch.amp.GradScaler('cuda', enabled=dev == 'cuda')
best, best_state, stopped = -1.0, None, False
for ep in range(a.epochs):
    model.train(); random.shuffle(train); total = 0.0
    for i in range(0, len(train), a.batch):
        if time.time() - START > a.minutes * 60:
            stopped = True; break
        rows = train[i:i + a.batch]
        with torch.autocast(dev, enabled=dev == 'cuda'):
            loss = torch.nn.functional.cross_entropy(model(**batch([r['text'] for r in rows])).logits.float(), torch.tensor([r['label'] for r in rows], device=dev), label_smoothing=0.05)
        amp.scale(loss).backward(); amp.unscale_(opt)
        torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
        amp.step(opt); amp.update(); opt.zero_grad(); sched.step(); total += loss.item() * len(rows)
    s = scores([r['text'] for r in val]); floor = max([x for x, r in zip(s, val) if not r['label']], default=0.5)
    caught = sum(x > floor for x, r in zip(s, val) if r['label']) / max(1, sum(r['label'] for r in val))
    print(f'epoch {ep + 1}: loss {total / len(train):.3f}, validation scams caught with no false alarm {caught:.1%}, {(time.time() - START) / 60:.1f} min')
    if caught > best:
        best, best_state = caught, {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}
    if stopped:
        print('Time limit reached: using the best epoch so far.'); break
model.load_state_dict(best_state)

# Export first, then score the exported 8-bit file, because that is what people would run.
os.makedirs(f'{a.out}/onnx', exist_ok=True)
model.to('cpu').float().eval(); dev = 'cpu'; tok.save_pretrained(a.out); model.config.save_pretrained(a.out)
enc = tok(['hello there', 'hi'], padding=True, return_tensors='pt'); names = [n for n in ('input_ids', 'attention_mask', 'token_type_ids') if n in enc]

class Wrap(torch.nn.Module):
    def __init__(self, m): super().__init__(); self.m = m
    def forward(self, *xs): return self.m(**dict(zip(names, xs))).logits

full, small = f'{a.out}/onnx/model.onnx', f'{a.out}/onnx/model_quantized.onnx'
torch.onnx.export(Wrap(model), tuple(enc[n] for n in names), full, input_names=names, output_names=['logits'], opset_version=17, dynamo=False,
                  dynamic_axes={**{n: {0: 'batch', 1: 'sequence'} for n in names}, 'logits': {0: 'batch'}})
from onnxruntime import InferenceSession
from onnxruntime.quantization import QuantType, quantize_dynamic
quantize_dynamic(full, small, weight_type=QuantType.QInt8); os.remove(full)
sess = InferenceSession(small, providers=['CPUExecutionProvider'])

def final(texts):
    out = []
    for i in range(0, len(texts), 32):
        e = tok(texts[i:i + 32], truncation=True, max_length=192, padding=True, return_tensors='np')
        z = sess.run(None, {n: e[n].astype('int64') for n in names})[0]
        out += [1 / (1 + math.exp(max(-60, min(60, float(r[0] - r[1]))))) for r in z]
    return out

threshold = max([0.5] + [x for x, r in zip(final([r['text'] for r in val]), val) if not r['label']])
rate = lambda rows, flag: {'caught': sum(f for f, r in zip(flag, rows) if r['label']), 'scams': sum(r['label'] for r in rows), 'false_alarms': sum(f for f, r in zip(flag, rows) if not r['label']), 'genuine': sum(not r['label'] for r in rows)}
report = {'base': a.base, 'gpu': gpu, 'minutes': round((time.time() - START) / 60, 1), 'stopped_early': stopped, 'threshold': threshold, 'size_mb': round(os.path.getsize(small) / 1e6, 1), 'sets': {}}
for name, rows in test.items():
    hit = [x > threshold for x in final([r['text'] for r in rows])]
    report['sets'][name] = {'rules': rate(rows, [r['rules'] for r in rows]), 'shipped now': rate(rows, [r['now'] for r in rows]),
                            'new model alone': rate(rows, hit), 'rules + new model': rate(rows, [r['rules'] or (h and r['sign']) for h, r in zip(hit, rows)])}

# Ship only if it catches clearly more than today's engine with no extra false alarm on any set.
S = report['sets']; tot = lambda how, k: sum(s[how][k] for s in S.values())
gain = (tot('rules + new model', 'caught') - tot('shipped now', 'caught')) / max(1, tot('shipped now', 'scams'))
no_worse = all(s['rules + new model']['false_alarms'] <= s['shipped now']['false_alarms'] for s in S.values())
report['gain_points'] = round(gain * 100, 1); report['ship'] = bool(no_worse and gain >= 0.03 and not a.limit)
json.dump(report, open(f'{a.out}/report.json', 'w'), indent=2)
for name, s in S.items():
    print(f'\n{name}')
    for how, r in s.items():
        caught = f"{r['caught'] / r['scams']:.1%} of {r['scams']} scams caught, " if r['scams'] else ''
        print(f"  {how:18} {caught}{r['false_alarms']}/{r['genuine']} false alarms")
print(f"\nSize {report['size_mb']} MB. Gain over today's engine: {report['gain_points']} points. Worth shipping: {'YES' if report['ship'] else 'NO'}")
