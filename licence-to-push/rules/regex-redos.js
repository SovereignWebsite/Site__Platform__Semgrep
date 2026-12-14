// ruleid: regex-overlapping-space-quantifiers
const x = /^([0-9][0-9 ,.]*)\s*([a-z]*)$/i.exec(cell);
// ruleid: regex-overlapping-space-quantifiers
const y = /^\s*[a-z \t]+$/.test(name);
// ruleid: regex-overlapping-space-quantifiers
const z = /([\w\s]+) +end/.exec(line);
// ok: regex-overlapping-space-quantifiers
const a = /^([0-9][0-9,.]*)\s*([a-z]*)$/i.exec(cell);
// ok: regex-overlapping-space-quantifiers
const b = /^[a-z]+\s*=\s*[0-9]+$/.test(pair);
// ok: regex-overlapping-space-quantifiers
const c = /[ ,.]/g;
