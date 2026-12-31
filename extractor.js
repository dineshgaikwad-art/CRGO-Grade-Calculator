/*
 * KRYFS diagram reader: finds the grade inputs on a customer core drawing.
 *
 * Input is positioned text (pdf.js text items, OCR words or spreadsheet cells), so a
 * label and its value are matched by where they sit on the page, not by customer-specific
 * rules. A value is only reported when a known label stands next to it (or directly
 * above it in a one-row table). Nothing is guessed: a field without a labelled value
 * comes back as missing and the app asks for it.
 *
 * Pure logic, no DOM and no network. Works in the browser (window.KryfsExtract) and in Node.
 */
(function (root) {
  'use strict';

  // ── NUMBERS ───────────────────────────────────────────────────────
  // OCR often reads 0 as O and 1 as l/I/| inside numbers; fix that only in tokens that are
  // otherwise numeric, so words are never changed.
  function normalizeToken(s, fromOcr) {
    var t = String(s || '').replace(/[\u0422\u0442]/g, 'T').replace(/[\u00a0\u2007\u202f]/g, ' ');
    t = t.replace(/[\u2013\u2014\u2212]/g, '-').replace(/[\u00b2]/g, '2');
    if (fromOcr) {
      // a table border read together with a number: "|3315.8" is 3315.8, not 13315.8
      if (/^[|\[\]]+\d/.test(t) || /\d[|\[\]]+$/.test(t)) t = t.replace(/^[|\[\]]+|[|\[\]]+$/g, '');
      // OCR often reads a decimal point as a dash: "9593-45" is 9593.45
      if (/^\d{3,6}-\d{2,3}$/.test(t)) t = t.replace('-', '.');
    }
    if (/^[\dOoIl|.,]+$/.test(t) && /\d/.test(t) && /[OoIl|]/.test(t)) {
      t = t.replace(/[Oo]/g, '0').replace(/[Il|]/g, '1');
    }
    return t;
  }

  // "2,446.02" -> 2446.02, "1831,3" -> 1831.3, "4926.7" -> 4926.7, "157,037" -> 157037
  function parseNumber(raw) {
    var s = String(raw).replace(/\s+/g, '');
    if (!/\d/.test(s)) return NaN;
    if (s.indexOf(',') >= 0 && s.indexOf('.') >= 0) s = s.replace(/,/g, '');
    else if (/,\d{3}(?!\d)/.test(s) && !/,\d{1,2}$/.test(s)) s = s.replace(/,/g, '');
    else s = s.replace(',', '.');
    s = s.replace(/\.+$/, '');
    if (!/^\d+(\.\d+)?$/.test(s)) return NaN;
    return parseFloat(s);
  }

  // A flux density is never above 2 T, so "1,699" next to a flux label is 1.699 (decimal comma)
  function parseFor(field, raw) {
    var v = parseNumber(raw);
    if (field === 'flux' && v > 2 && /^[12],\d{1,4}$/.test(String(raw).trim())) v = parseFloat(String(raw).trim().replace(',', '.'));
    return v;
  }

  // ── LINES ─────────────────────────────────────────────────────────
  // tokens: [{ t, x0, y0, x1, y1 }] in reading orientation (y grows downward).
  function buildLines(tokens, meta) {
    var toks = [];
    for (var i = 0; i < tokens.length; i++) {
      var k = tokens[i];
      var text = normalizeToken(k.t, meta && meta.source === 'ocr').trim();
      if (!text) continue;
      var h = Math.max(1, k.y1 - k.y0);
      toks.push({ t: text, x0: k.x0, x1: Math.max(k.x1, k.x0 + 1), y0: k.y0, y1: k.y1, h: h, yc: (k.y0 + k.y1) / 2, conf: k.conf });
    }
    toks.sort(function (a, b) { return a.yc - b.yc || a.x0 - b.x0; });
    var lines = [];
    for (var j = 0; j < toks.length; j++) {
      var tk = toks[j];
      var best = null, bestD = Infinity;
      for (var L = lines.length - 1; L >= 0 && L >= lines.length - 12; L--) {
        var ln = lines[L];
        var tol = Math.max(1.5, 0.5 * Math.min(tk.h, ln.h));
        var d = Math.abs(ln.yc - tk.yc);
        if (d <= tol && d < bestD) { best = ln; bestD = d; }
      }
      if (best) {
        best.toks.push(tk);
        best.yc = (best.yc * (best.toks.length - 1) + tk.yc) / best.toks.length;
        best.h = Math.max(best.h, tk.h);
      } else {
        lines.push({ yc: tk.yc, h: tk.h, toks: [tk] });
      }
    }
    lines.sort(function (a, b) { return a.yc - b.yc; });
    lines.forEach(function (ln) {
      ln.toks.sort(function (a, b) { return a.x0 - b.x0; });
      var text = '', starts = [];
      ln.toks.forEach(function (tk, n) {
        if (n) text += ' ';
        starts.push(text.length);
        text += tk.t;
      });
      ln.text = text;
      ln.starts = starts;
      ln.page = meta && meta.page || 1;
      ln.source = meta && meta.source || 'text';
    });
    return lines;
  }

  // Token index that holds character offset `pos` of a line's text
  function tokenAt(line, pos) {
    var idx = 0;
    for (var i = 0; i < line.starts.length; i++) if (line.starts[i] <= pos) idx = i;
    return idx;
  }

  // ── FIELD LABELS ──────────────────────────────────────────────────
  // Gap allowed between a label and its value: punctuation, a bracketed qualifier like
  // (kg) (W) (T) (Max.) [Hz], and a few filler words. Nothing else, so a value is never
  // taken from the next label on the same line.
  var FILL = '(?:\\s*(?:[:=\\-~.,|<>\u2264]|\\([^()]{0,14}\\)|\\[[^\\[\\]]{0,10}\\]|in|of|per|kgs?\\.?|max\\.?|maximum|approx\\.?|shall\\s+not\\s+exceed|not\\s+to\\s+exceed|not\\s+exceed|is|=)\\s*)*?';
  var NUM = '\\s*(\\d[\\d,]*(?:\\.\\d+)?)';
  // the unit may follow the number directly or in brackets: "13868[Lb]", "4000 (kVA)"
  var UNIT = '\\s*[\\[(]?\\s*(kgs?|kg|lbs?|pounds?|watts?|kw|w|tesla|t|gauss|hz|kva|mva|mm2|mm\\^2|mm|cm2|cm\\^2|sq\\.?\\s*cm|sq\\.?\\s*mm|sq\\.?\\s*in(?:ch(?:es)?)?|in2|dm2)?\\s*[\\])]?(?![a-z0-9])';

  // prio: higher wins. below: the value may sit directly under the label (header cell).
  var FIELDS = {
    cwt: {
      min: 5, max: 150000, unit: 'kg',
      labels: [
        [100, '(?:total\\s+)?core\\s+(?:used\\s+)?(?:weight|wght|wt)(?:\\s+in\\s+kgs?\\.?)?', true],
        [100, '(?:total\\s+)?core\\s+net\\s+(?:weight|wt)', true],
        [95, 'eisen[\\s\\-]*gewicht', true],
        [85, 'active\\s+iron(?:\\s+(?:weight|wt))?', true],
        [100, 'total\\s+(?:wt|weight)\\.?\\s*of\\s+core', true],
        [100, '(?:weight|wght|wt)\\.?\\s*\\/\\s*set', true],
        [100, 'total\\s+weight\\s+per\\s+set', true],
        [95, 'weight\\s+core', true],
        [90, 'total\\s+(?:core\\s+)?(?:weight|mass)(?!\\s*(?:of|per)\\s+(?:limb|yoke|leg|step|flitch|plate|side|centre|center))', true],
        [85, '(?:total\\s+)?net\\s+(?:weight|wt|mass)(?!\\s*(?:of|per)\\s)', false],
        [60, 'total\\s+wt\\.?', false],
        [50, 'total\\s+built\\s+weight', false],
        [50, '(?:^|\\s)mass(?=\\s|$|[:=])', false],
        [30, 'gross\\s+weight', true]
      ],
      reject: /\b(?:limb|yoke|leg|step|per\s+kg|w\s*\/\s*kg|density|kg\s*\/\s*(?:dm|m)3)\b/i
    },
    nll: {
      min: 5, max: 200000, unit: 'W',
      labels: [
        [100, 'no[\\s.\\-]*load\\s+loss(?:es)?', true],
        [100, '\\bn\\.?\\s?l\\.?\\s?l\\b\\.?(?!\\s*oss)(?!\\s*\\(\\s*cal)', true],
        [100, 'n\\s?l\\s?l?\\s?oss\\s*\\(\\s*guar\\w*\\.?\\s*\\)', true],
        [100, 'guar\\w*\\.?\\s+(?:no\\s+load\\s+)?loss(?:es)?', true],
        [100, 'gtd\\.?\\s+(?:nll|loss(?:es)?)', true],
        [95, '\\bp\\s?o\\s*[\\[(]\\s*k?w\\s*[\\])]', true],
        [100, 'leerlaufverlust\\w*', true],
        [90, 'iron\\s+loss(?:es)?(?!\\s*(?:per|\\/))', true],
        [95, '(?:max(?:imum)?\\.?|build)\\s+core\\s+loss(?:es)?', true],
        [90, 'core\\s+loss(?:es)?(?!\\s*(?:per|\\/))', true],
        [40, 'n\\s?l\\s?l?\\s?oss\\s*\\(\\s*calc?\\w*\\.?\\s*\\)', false],
        [40, 'calculated\\s+(?:no\\s+load\\s+)?loss(?:es)?', false]
      ],
      reject: /(?:per\s+kg|w\s*\/\s*kg|watts?\s*\/\s*kg|watt\s+loss\s+per)/i
    },
    flux: {
      min: 1.0, max: 2.0, unit: 'T',
      labels: [
        [100, '(?:design(?:ed)?\\s+|working\\s+|maximum\\s+|max\\.?\\s+|nominal\\s+)?flux\\s+density', true],
        [95, 'indu[ck]tion', true],
        [95, 'operating\\s+flux(?:\\s+density)?', true],
        [90, '\\bf\\.\\s?d\\.?|\\bfd\\.?(?=\\s*[\\-:=.]|\\s*\\d)', false],
        [85, '\\bb\\s?m(?:ax)?\\b', false],
        [70, '(?:^|[\\s,])b(?=\\s*[\\-=:]\\s*\\d\\.\\d+\\s*t)', false]
      ],
      reject: /(?:w\s*\/\s*kg|watts?\s*\/\s*kg|loss\s+per\s+kg)/i
    },
    freq: {
      min: 50, max: 60, unit: 'Hz',
      labels: [
        [100, 'frequen(?:cy|z)', true],
        [100, '\\bfreq\\.?', true]
      ]
    },
    rating: {
      min: 5, max: 1000000, unit: 'kVA',
      labels: [
        [100, 'rating(?:\\s+in\\s+kva)?', false],
        [100, 'leistung', false],
        [90, '\\bpower(?=\\s*[:=]?\\s*\\d)', false],
        [90, '\\bkva(?=\\s*[:=]\\s*\\d)', false],
        [80, 'capacity', false]
      ]
    },
    vturn: {
      min: 0.3, max: 600, unit: 'V',
      labels: [
        [100, 'volts?\\s*\\/\\s*turns?', true],
        [100, 'volts?\\s+per\\s+turns?', true],
        [80, '\\be\\.?t\\.?(?=\\s*[:=])', false],
        [100, 'v\\s*\\/\\s*turns?', false],
        [95, '\\buw\\s*\\[\\s*v\\s*\\/\\s*wdg\\s*\\]', true]
      ]
    },
    area: {
      min: 1, max: 5000000, unit: '',
      labels: [
        [100, 'net\\s+(?:core\\s+)?(?:section(?:al)?\\s+)?area', true],
        [100, 'net\\s+section', true],
        [100, 'net\\s+c\\s*\\/\\s*s(?:\\s+area)?', true],
        [90, '\\ba[_\\s]?net\\b', true],
        [80, '\\ba[ci](?=\\s*[\\[(:=])', false],
        [95, '(?:core\\s+|net\\s+)?cross[\\s\\-]*section(?:al)?(?:\\s+area)?', true],
        [90, 'magnetic\\s+area', true],
        [80, '\\bag\\s?l?(?=\\s*[\\-:=])', false]
      ]
    }
  };

  function compileLabel(l) {
    return {
      prio: l[0],
      re: new RegExp('(' + l[1] + ')' + FILL + NUM + UNIT, 'gi'),
      label: new RegExp(l[1], 'gi'),
      below: l[2]
    };
  }
  var compiled = {};
  Object.keys(FIELDS).forEach(function (f) {
    compiled[f] = FIELDS[f].labels.map(compileLabel);
  });

  // Names added in the app by an admin ("Lamination Wt" = core weight). Taken as plain text:
  // letters and digits as written, any run of spaces matches any spacing. Nothing else is special.
  var MAX_EXTRA_LABEL = 40;
  function extraLabelPattern(text) {
    var t = String(text || '').replace(/\s+/g, ' ').trim().slice(0, MAX_EXTRA_LABEL);
    if (t.length < 2 || !/[a-z]/i.test(t)) return null;
    var body = t.split(' ').map(function (w) { return w.replace(/[.*+?^${}()|[\]\\\/-]/g, '\\$&'); }).join('\\s+');
    return (/^[a-z0-9]/i.test(t) ? '\\b' : '') + body + (/[a-z0-9]$/i.test(t) ? '(?![a-z0-9])' : '');
  }
  function compiledWith(extra) {
    if (!extra || typeof extra !== 'object') return compiled;
    var out = {};
    Object.keys(compiled).forEach(function (f) {
      var list = Array.isArray(extra[f]) ? extra[f].slice(0, 100) : [];
      var more = [];
      list.forEach(function (text) { var p = extraLabelPattern(text); if (p) more.push(compileLabel([95, p, true])); });
      out[f] = compiled[f].concat(more);
    });
    return out;
  }

  // Is this name already understood for the field (built-in)? Used to avoid adding duplicates.
  function knowsLabel(field, text) {
    var t = String(text || '').replace(/\s+/g, ' ').trim();
    if (!compiled[field] || !t) return false;
    return compiled[field].some(function (L) {
      L.label.lastIndex = 0;
      var m = L.label.exec(t + ' : 1'); // some labels need a value after them ("FD : 1.6")
      return !!m && m[0].trim().length >= t.replace(/[\s.:=\-]+$/, '').length;
    });
  }

  // ── VALUE CHECKS ──────────────────────────────────────────────────
  var LB_TO_KG = 0.45359237;
  function convert(field, val, unit, labelText) {
    unit = (unit || '').toLowerCase();
    var ctx = String(labelText || '').toLowerCase();
    if (field === 'flux') {
      if (unit === 'gauss' || /gauss/.test(ctx) || (val >= 10000 && val <= 20000)) return val / 10000;
      return val;
    }
    if (field === 'cwt' && (/^(lbs?|pounds?)$/.test(unit) || (!unit && /[\[(]\s*lbs?\s*[\])]|\blbs\b|\bpounds?\b/.test(ctx)))) {
      return Math.round(val * LB_TO_KG * 100) / 100;
    }
    if (field === 'nll' && (unit === 'kw' || (!unit && /[\[(]\s*kw\s*[\])]/.test(ctx)))) return val * 1000;
    if (field === 'rating' && (unit === 'mva' || /mva/i.test(labelText || ''))) return val * 1000;
    return val;
  }

  function unitAllowed(field, unit) {
    unit = (unit || '').toLowerCase();
    if (!unit) return true;
    var ok = {
      cwt: /^(kgs?|kg|lbs?|pounds?)$/,
      nll: /^(watts?|w|kw)$/,
      flux: /^(t|tesla|gauss)$/,
      freq: /^hz$/,
      rating: /^(kva|mva)$/,
      vturn: /^$/,
      area: /^(mm2|mm\^2|mm|cm2|cm\^2|sq\.?\s*cm|sq\.?\s*mm|sq\.?\s*in(?:ch(?:es)?)?|in2|dm2)$/
    }[field];
    return ok ? ok.test(unit) : true;
  }

  function areaUnit(text, val) {
    var s = String(text || '').toLowerCase();
    if (/dm\s*\^?\s*2|dm²/.test(s)) return 'dm2';
    if (/sq\.?\s*in|in\s*\^?\s*2\b|in²/.test(s)) return 'in2';
    if (/mm\s*\^?\s*2|sq\.?\s*mm|\(mm\b|mm²/.test(s)) return 'mm2';
    if (/cm\s*\^?\s*2|sq\.?\s*cm|cm²/.test(s)) return 'cm2';
    if (val > 5000) return 'mm2';
    if (val < 25) return 'dm2';
    return 'cm2';
  }

  // the form knows mm², cm² and dm²: square inches are turned into cm²
  function toCm2IfInches(cand, unit) {
    if (unit === 'in2') { cand.value = Math.round(cand.value * 6.4516 * 100) / 100; cand.unit = 'cm2'; }
    else cand.unit = unit;
  }

  // ── SEARCH ────────────────────────────────────────────────────────
  function pushCand(out, field, c) {
    var F = FIELDS[field];
    if (!(c.value >= F.min && c.value <= F.max)) return;
    if (field === 'freq' && c.value !== 50 && c.value !== 60) return;
    (out[field] = out[field] || []).push(c);
  }

  // Text in front of position `pos` that belongs to the same table cell: stops at a wide gap
  // between two words, so a header of another column ("LEG", "YOKE") does not count.
  function cellBefore(ln, pos) {
    var i = tokenAt(ln, pos);
    while (i > 0 && ln.toks[i].x0 - ln.toks[i - 1].x1 < ln.h * 2.5) i--;
    return ln.text.slice(Math.max(ln.starts[i], pos - 25), pos);
  }

  function findSameLine(lines, out, comp) {
    comp = comp || compiled;
    lines.forEach(function (ln, li) {
      Object.keys(comp).forEach(function (field) {
        var F = FIELDS[field];
        comp[field].forEach(function (L) {
          L.re.lastIndex = 0;
          var m;
          while ((m = L.re.exec(ln.text)) !== null) {
            var labelText = m[1];
            var around = cellBefore(ln, m.index) + m[0];
            if (F.reject && F.reject.test(around)) continue;
            var unit = m[3] || '';
            if (!unitAllowed(field, unit)) continue;
            var raw = parseFor(field, m[2]);
            if (isNaN(raw)) continue;
            var val = convert(field, raw, unit, m[0]);
            var cand = { value: val, prio: L.prio, u: unit, page: ln.page, line: li, source: ln.source, how: 'same line', text: ln.text.slice(m.index, m.index + m[0].length).trim(), y: ln.yc };
            if (field === 'area') toCm2IfInches(cand, areaUnit(m[0] + ' ' + ln.text.slice(m.index + m[0].length, m.index + m[0].length + 8), val));
            pushCand(out, field, cand);
          }
        });
      });
    });
  }

  // Table headers often wrap over two or three lines ("GROSS" / "WEIGHT (kg)").
  // Join words stacked in the same column into one header cell.
  function headerCells(lines) {
    var cells = [];
    for (var i = 0; i < lines.length; i++) {
      lines[i].toks.forEach(function (a) {
        if (!/[a-z]{2}/i.test(a.t)) return;
        var text = a.t, cur = a, bottom = i, x0 = a.x0, x1 = a.x1;
        for (var k = i + 1; k < lines.length && k <= i + 2; k++) {
          var nx = lines[k];
          if (nx.page !== lines[i].page || nx.yc - lines[bottom].yc > Math.max(cur.h, 1) * 1.9) break;
          var b = null;
          nx.toks.forEach(function (tk) {
            var ov = Math.min(tk.x1, x1) - Math.max(tk.x0, x0);
            if (ov > 0.4 * Math.min(tk.x1 - tk.x0, x1 - x0) && /[a-z(]/i.test(tk.t)) b = b || tk;
          });
          if (!b) continue; // a line of another column sits in between
          text += ' ' + b.t;
          cur = b; bottom = k;
          x0 = Math.min(x0, b.x0); x1 = Math.max(x1, b.x1);
        }
        if (bottom > i) {
          cells.push({ text: text, toks: [{ t: text, x0: x0, x1: x1, y0: a.y0, y1: cur.y1, h: cur.h }], starts: [0], page: lines[i].page, source: lines[i].source, yc: lines[bottom].yc, h: lines[bottom].h, idx: bottom });
        }
      });
    }
    return cells;
  }

  // Header-style cells: label on one line, its single value in the cell right below.
  // Only used when the column under the label holds exactly one number before the next
  // text, so a step table (many numbers under a header) is never read this way.
  // A "net weight" column with many rows is read from the table's TOTAL row instead.
  function findBelow(lines, out, comp) {
    comp = comp || compiled;
    var labelLines = lines.map(function (ln, li) { return { ln: ln, idx: li }; })
      .concat(headerCells(lines).map(function (c) { return { ln: c, idx: c.idx }; }));
    labelLines.forEach(function (entry) {
      var ln = entry.ln, li = entry.idx;
      Object.keys(comp).forEach(function (field) {
        var F = FIELDS[field];
        comp[field].forEach(function (L) {
          L.label.lastIndex = 0;
          var m;
          while ((m = L.label.exec(ln.text)) !== null) {
            if (!m[0]) { L.label.lastIndex++; continue; }
            var rest = ln.text.slice(m.index + m[0].length, m.index + m[0].length + 30);
            if (new RegExp('^' + FILL + '\\d').test(rest)) continue; // value on the same line
            var around = ln.text.slice(Math.max(0, m.index - 25), m.index + m[0].length + 20);
            if (F.reject && F.reject.test(around)) continue;
            var t0 = ln.toks[tokenAt(ln, m.index)], t1 = ln.toks[tokenAt(ln, m.index + m[0].length - 1)];
            var cx0 = t0.x0 - ln.h * 0.5, cx1 = t1.x1 + ln.h * 0.5;
            var inColumn = function (tk) { var c = (tk.x0 + tk.x1) / 2; return c >= cx0 && c <= cx1; };
            var found = [];
            for (var k = li + 1; k < lines.length && k <= li + 4; k++) {
              var nx = lines[k];
              if (nx.page !== ln.page || nx.yc - ln.yc > ln.h * 4.5) break;
              var inCol = nx.toks.filter(inColumn);
              if (!inCol.length) continue;
              var nums = inCol.filter(function (tk) { return /^\d[\d,]*(\.\d+)?$/.test(tk.t); });
              if (nums.length !== inCol.length) break; // text: the cell ended
              found = found.concat(nums.map(function (tk) { return { tk: tk, line: k }; }));
              if (found.length > 1) break;
            }
            if (L.below && found.length === 1) {
              var raw = parseFor(field, found[0].tk.t);
              if (!isNaN(raw)) {
                var cand = { value: convert(field, raw, '', m[0] + ' ' + ln.text.slice(m.index + m[0].length, m.index + m[0].length + 12)), prio: L.prio - 10, page: ln.page, line: found[0].line, source: ln.source, how: 'below label', text: m[0].trim() + ' \u2193 ' + found[0].tk.t, y: ln.yc };
                if (field === 'area') toCm2IfInches(cand, areaUnit(ln.text, cand.value));
                pushCand(out, field, cand);
              }
            } else if (field === 'cwt' && found.length > 1 && /net/i.test(m[0])) {
              for (var r = li + 1; r < lines.length && r <= li + 80; r++) {
                var row = lines[r];
                if (row.page !== ln.page) break;
                if (!/^total\b/i.test(row.text)) continue;
                var cell = row.toks.filter(function (tk) { return inColumn(tk) && /^\d[\d,]*(\.\d+)?$/.test(tk.t); });
                if (cell.length === 1) {
                  var v = parseNumber(cell[0].t);
                  if (!isNaN(v)) pushCand(out, field, { value: v, prio: 70, page: ln.page, line: r, source: ln.source, how: 'table total', text: m[0].trim() + ' \u2192 TOTAL ' + cell[0].t, y: row.yc });
                }
                break;
              }
            }
          }
        });
      });
    });
  }

  // Extra patterns that are not "label then value"
  function findSpecial(lines, out, info) {
    lines.forEach(function (ln, li) {
      var s = ln.text;
      var m;
      // "BUILD CORE LOSSES = 2140 watts maximum @ 1.7 T": flux at which the loss is given
      var lossAt = /(?:loss(?:es)?|watts?)\b[^@]{0,60}?(?:@|\bat)\s*(\d\.\d{1,4})\s*(?:t|tesla)\b/i.exec(s);
      if (lossAt && !/per\s+kg|w\s*\/\s*kg|watts?\s*\/\s*kg/i.test(s)) {
        pushCand(out, 'flux', { value: parseFloat(lossAt[1]), prio: 80, page: ln.page, line: li, source: ln.source, how: 'loss test point', text: lossAt[0].trim(), y: ln.yc });
        // the loss itself: "... AT 1.7 T = 2407 W" on the same line
        var after = s.slice(lossAt.index + lossAt[0].length);
        var lv = /^\s*[=:]\s*(\d{2,6}(?:\.\d+)?)\s*(?:w|watts?)\b/i.exec(after);
        if (lv) {
          pushCand(out, 'nll', { value: parseFloat(lv[1]), prio: 85, page: ln.page, line: li, source: ln.source, how: 'loss at flux', text: (lossAt[0] + lv[0]).trim(), y: ln.yc });
        } else if (/^\s*[=:]\s*$/.test(after)) {
          // the value was printed a little lower, so it landed on a neighbouring line:
          // a number followed by W, just right of the "=" and at about the same height
          var endTok = ln.toks[ln.toks.length - 1];
          for (var k = Math.max(0, li - 1); k <= Math.min(lines.length - 1, li + 1); k++) {
            var nl = lines[k];
            if (k === li || nl.page !== ln.page || Math.abs(nl.yc - ln.yc) > ln.h * 1.6) continue;
            for (var q = 0; q < nl.toks.length; q++) {
              var tk = nl.toks[q];
              if (tk.x0 < endTok.x1 - ln.h || tk.x0 > endTok.x1 + ln.h * 15) continue;
              var both = /^(\d{2,6}(?:\.\d+)?)\s*(w|watts?)$/i.exec(tk.t);
              var next = nl.toks[q + 1];
              var num = both ? both[1] : (/^\d{2,6}(?:\.\d+)?$/.test(tk.t) && next && /^(?:w|watts?)(?![a-z\/])/i.test(next.t) ? tk.t : null);
              if (num) {
                pushCand(out, 'nll', { value: parseFloat(num), prio: 85, page: ln.page, line: li, source: ln.source, how: 'loss at flux', text: lossAt[0].trim() + ' = ' + num + ' W', y: ln.yc });
                k = lines.length; break;
              }
            }
          }
        }
      }
      // a number written with its Tesla unit, without a label
      var tes = /(?:^|\s)(\d\.\d{1,4})\s*tesla\b/i.exec(s);
      if (tes && !/w\s*\/\s*kg|per\s+kg/i.test(s.slice(Math.max(0, tes.index - 30), tes.index))) {
        pushCand(out, 'flux', { value: parseFloat(tes[1]), prio: 55, page: ln.page, line: li, source: ln.source, how: 'unit only', text: tes[0].trim(), y: ln.yc });
      }
      // "50 Hz" anywhere
      var hz = /(?:^|[\s(@])(50|60)\s*hz\b/i.exec(s);
      if (hz) pushCand(out, 'freq', { value: parseInt(hz[1], 10), prio: 70, page: ln.page, line: li, source: ln.source, how: 'unit only', text: hz[0].trim(), y: ln.yc });
      // "3200 KVA", "13.2MVA", "16/20 MVA"
      var mva = /(?:^|[\s,(\/])(\d{1,3}(?:\.\d+)?)\s*mva\b/i.exec(s);
      if (mva) pushCand(out, 'rating', { value: parseFloat(mva[1]) * 1000, prio: 70, page: ln.page, line: li, source: ln.source, how: 'unit only', text: mva[0].trim(), y: ln.yc });
      var kva = /(?:^|[\s,(:])(\d{2,6})\s*kva\b/i.exec(s);
      if (kva) pushCand(out, 'rating', { value: parseInt(kva[1], 10), prio: 65, page: ln.page, line: li, source: ln.source, how: 'unit only', text: kva[0].trim(), y: ln.yc });
      // the grade limit some customers write: "0.85 W/Kg Max @ 1.7T"
      if (!info.wkgSpec) {
        var spec = /(\d\.\d{1,3})\s*w(?:atts?)?\s*\/\s*kg[^@\n]{0,20}(?:@|at)\s*(\d\.\d{1,2})\s*(?:t|tesla)\b/i.exec(s);
        if (spec) info.wkgSpec = { value: parseFloat(spec[1]), at: parseFloat(spec[2]), text: spec[0].trim(), page: ln.page };
      }
      // reference / drawing number
      if (!info.ref) {
        m = /(?:dwg|drg|drawing)\.?\s*no\.?\s*[:\-]?\s*([A-Z0-9][A-Z0-9\/\-_.]{2,30})/i.exec(s) ||
            /(?:s\.?\s?o\.?|order|work\s+order|w\.?\s?o\.?)\s*no\.?\s*[:.\-#]?\s*([A-Z0-9][A-Z0-9\/\-_.]{2,30})/i.exec(s) ||
            /(?:specification|spec\.?)\s*(?:no\.?)?\s*[:\-]\s*([A-Z0-9][A-Z0-9\/\-_.]{2,30})/i.exec(s) ||
            /(?:job|ref(?:erence)?)\.?\s*no\.?\s*[:.\-#]?\s*([A-Z0-9][A-Z0-9\/\-_.]{2,30})/i.exec(s) ||
            /\bw\.?\s?o\.?\s*#\s*([A-Z0-9][A-Z0-9\/\-_.]{2,30})/i.exec(s);
        if (m && /\d/.test(m[1])) info.ref = { value: m[1].replace(/[.\-]+$/, ''), text: m[0].trim(), page: ln.page };
      }
    });
  }

  function findCustomer(lines, known) {
    var all = lines.map(function (l) { return l.text; }).join('\n');
    var flat = all.toLowerCase().replace(/[^a-z0-9]+/g, ' ');
    var list = (known || []).filter(function (n) { return n && String(n).trim().length >= 3; });
    // longest names first so "ABC Power Ltd" wins over "ABC"
    list.sort(function (a, b) { return String(b).length - String(a).length; });
    for (var i = 0; i < list.length; i++) {
      var words = String(list[i]).toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim().split(' ');
      var key = words.filter(function (w) { return w.length >= 3 && !/^(the|and|ltd|pvt|private|limited|india|transformers?|technologies|technology|industries|electricals?|power|energy|company|co)$/.test(w); });
      if (!key.length) continue;
      var re = new RegExp('(?:^| )' + key[0] + '(?: |$)');
      if (re.test(flat)) return { value: String(list[i]), text: key[0], how: 'customer list' };
    }
    for (var j = 0; j < lines.length; j++) {
      var m = /customer\s*(?:name)?\s*[:\-]?\s*([A-Za-z][A-Za-z0-9 .&\-]{2,60})$/i.exec(lines[j].text);
      if (m && /[a-z]{3}/i.test(m[1])) return { value: m[1].trim(), text: m[0].trim(), how: 'customer label' };
    }
    return null;
  }

  // ── PICK ──────────────────────────────────────────────────────────
  function pick(field, cands) {
    if (!cands || !cands.length) return null;
    var top = Math.max.apply(null, cands.map(function (c) { return c.prio; }));
    var best = cands.filter(function (c) { return c.prio === top; });
    // Same label strength: a total weight is never smaller than the part weights,
    // for everything else the first one on the drawing wins.
    best.sort(function (a, b) {
      if (field === 'cwt' && a.value !== b.value) return b.value - a.value;
      return (a.page - b.page) || (a.y - b.y);
    });
    var chosen = best[0];
    var seen = {};
    seen[chosen.value] = true;
    var alts = [];
    cands.slice().sort(function (a, b) { return b.prio - a.prio; }).forEach(function (c) {
      if (seen[c.value]) return;
      seen[c.value] = true;
      alts.push({ value: c.value, text: c.text, page: c.page });
    });
    var out = {
      value: chosen.value,
      text: chosen.text,
      page: chosen.page,
      source: chosen.source,
      how: chosen.how,
      prio: chosen.prio,
      unit: chosen.unit,
      alternatives: alts.slice(0, 4)
    };
    // 'ok' = clear label on digital text; 'check' = read by OCR, weak label, or a
    // different value with the same label strength exists
    var conflict = best.some(function (c) { return c.value !== chosen.value; }) && field !== 'cwt';
    // several "TOTAL WT" values (yoke, legs ... and the core): the one equal to the sum of the others
    var parts = field === 'cwt' ? best.filter(function (c) { return c.value < chosen.value; }) : [];
    var partSum = 0;
    var seenPart = {};
    parts.forEach(function (c) { if (!seenPart[c.value]) { seenPart[c.value] = true; partSum += c.value; } });
    var sumOk = parts.length >= 2 && Math.abs(partSum - chosen.value) <= chosen.value * 0.005;
    out.status = ((chosen.prio >= 80 || sumOk) && chosen.source !== 'ocr' && !conflict) ? 'ok' : 'check';
    if (chosen.source === 'ocr') out.note = 'Read by OCR';
    else if (sumOk) out.note = 'Equals the sum of the part weights';
    else if (chosen.prio < 80) out.note = 'Weak label';
    if (conflict) out.note = 'Drawing shows more than one value';
    return out;
  }

  // pages: [{ page, source: 'text'|'ocr'|'sheet', tokens: [...] }]
  // Core construction stated on the drawing: "5 limb", "five-leg core", "# of Legs: 5", "No. of limbs 3".
  // Only an explicit 3 or 5 counts; anything else is left to the user (3-limb is the default).
  var LIMB_WORDS = { three: 3, five: 5 };
  function findLimbs(lines) {
    for (var i = 0; i < lines.length; i++) {
      var t = lines[i].text;
      // bounded separators only: no nested or overlapping repeats (no slow regex on crafted text)
      var m = t.match(/(?:#|\bno\.?|\bnumber)[ ]{0,3}of[ ]{0,3}(?:leg|limb)s?[ :=\-]{0,4}(\d)\b/i) ||
        t.match(/\b([35]|three|five)[ \-]{0,3}(?:leg|limb)s?\b/i);
      if (!m) continue;
      var n = LIMB_WORDS[String(m[1]).toLowerCase()] || parseInt(m[1], 10);
      var at = Math.max(0, m.index - 20);
      if (n === 3 || n === 5) return { value: n, text: (at > 0 ? '\u2026' : '') + t.slice(at, m.index + m[0].length + 12).trim(), page: lines[i].page };
    }
    return null;
  }

  // OCR words read with less confidence than this are left out of the normal search
  var MIN_OCR_CONF = 30;

  function extract(pages, opts) {
    opts = opts || {};
    var lines = [];
    var unclearLines = [];
    (pages || []).forEach(function (p) {
      var meta = { page: p.page || 1, source: p.source || 'text' };
      var toks = p.tokens || [];
      var sure = meta.source === 'ocr' ? toks.filter(function (t) { return typeof t.conf !== 'number' || t.conf >= MIN_OCR_CONF; }) : toks;
      lines = lines.concat(buildLines(sure, meta));
      if (sure.length < toks.length) unclearLines = unclearLines.concat(buildLines(toks, meta));
    });
    var cands = {};
    var info = {};
    var comp = compiledWith(opts.extraLabels);
    findSameLine(lines, cands, comp);
    findBelow(lines, cands, comp);
    findSpecial(lines, cands, info);

    var fields = {};
    ['cwt', 'nll', 'flux', 'freq', 'rating', 'vturn', 'area'].forEach(function (f) {
      fields[f] = pick(f, cands[f]);
    });
    // A main value still missing on a scan: try the unclear OCR words too, but only a strong
    // label with the unit written next to the number ("FD. -1.467T"). Always to be checked.
    if (unclearLines.length && (!fields.cwt || !fields.nll || !fields.flux)) {
      var more = {};
      findSameLine(unclearLines, more, comp);
      ['cwt', 'nll', 'flux'].forEach(function (f) {
        if (fields[f]) return;
        var list = (more[f] || []).filter(function (c) { return c.u && c.prio >= 90; });
        var got = pick(f, list);
        if (got) { got.status = 'check'; got.note = 'Unclear on the scan'; fields[f] = got; }
      });
    }
    // a weight and a loss are never the same number
    if (fields.nll && fields.cwt && fields.nll.value === fields.cwt.value) fields.nll = null;

    // Flux from V/T and net area when the drawing gives no flux (E = 4.44 f B A)
    if (!fields.flux && fields.vturn && fields.area) {
      var f = fields.freq ? fields.freq.value : 50;
      var u = fields.area.unit || areaUnit('', fields.area.value);
      var cm2 = u === 'mm2' ? fields.area.value / 100 : (u === 'dm2' ? fields.area.value * 100 : fields.area.value);
      var b = fields.vturn.value * 10000 / (4.44 * f * cm2);
      if (b >= 1.0 && b <= 2.0) {
        fields.flux = { value: Math.round(b * 1000) / 1000, status: 'check', how: 'calculated', note: 'Calculated from Volts/Turn and net area', text: 'V/T ' + fields.vturn.value + ', area ' + fields.area.value + ' ' + u, alternatives: [] };
      }
    }

    var cust = findCustomer(lines, opts.customers);
    var limbs = findLimbs(lines);
    // not on the drawing: a file name like "CORE 5 LIMB.pdf" still tells it (to be checked)
    if (!limbs && opts.fileName) {
      var byName = findLimbs([{ text: String(opts.fileName).replace(/[_]+/g, ' ').slice(0, 200), page: null }]);
      if (byName) limbs = { value: byName.value, text: String(opts.fileName).slice(0, 80), page: null, fromFile: true };
    }

    // Do the three values fit together? Specific loss of CRGO is roughly 0.5 - 2.2 W/kg.
    var warnings = [];
    if (fields.cwt && fields.nll) {
      var wkg = fields.nll.value / fields.cwt.value;
      if (fields.flux) wkg = wkg * Math.pow(1.7 / fields.flux.value, 2);
      if (!(wkg >= 0.4 && wkg <= 2.5)) {
        warnings.push('Weight and No-Load Loss do not fit together (' + wkg.toFixed(3) + ' W/kg). Check both values.');
        fields.cwt.status = 'check';
        fields.nll.status = 'check';
      }
    }

    var essentials = ['cwt', 'nll', 'flux'];
    var missing = essentials.filter(function (k) { return !fields[k]; });
    var toCheck = essentials.filter(function (k) { return fields[k] && fields[k].status !== 'ok'; });
    return {
      fields: fields,
      customer: cust,
      limbs: limbs,
      ref: info.ref || null,
      wkgSpec: info.wkgSpec || null,
      missing: missing,
      toCheck: toCheck,
      warnings: warnings,
      lineCount: lines.length,
      textSample: lines.slice(0, 60).map(function (l) { return l.text; }).join('\n')
    };
  }

  // ── TOKEN SOURCES ─────────────────────────────────────────────────
  // pdf.js: items from page.getTextContent(), viewport from page.getViewport({scale:1}).
  // Text drawn sideways (title blocks, rotated tables) is turned into its own reading frame.
  function tokensFromPdfItems(items, viewportTransform, util) {
    var buckets = {};
    (items || []).forEach(function (it) {
      if (!it.str || !it.str.trim()) return;
      var t = util.transform(viewportTransform, it.transform);
      var ang = Math.atan2(t[1], t[0]) * 180 / Math.PI;
      var q = ((Math.round(ang / 90) * 90) % 360 + 360) % 360;
      var fs = Math.hypot(t[2], t[3]) || it.height || 8;
      var x = t[4], y = t[5], X, Y;
      if (q === 0) { X = x; Y = y; }
      else if (q === 270) { X = -y; Y = x; }
      else if (q === 90) { X = y; Y = -x; }
      else { X = -x; Y = -y; }
      var w = it.width * (Math.hypot(viewportTransform[0], viewportTransform[1]) || 1);
      (buckets[q] = buckets[q] || []).push({ t: it.str, x0: X, x1: X + Math.max(w, 1), y0: Y - fs, y1: Y });
    });
    return buckets; // { angle: tokens }
  }

  // Tesseract.js "blocks" output -> word tokens
  function tokensFromOcrBlocks(blocks, minConf) {
    var out = [];
    (blocks || []).forEach(function (b) {
      (b.paragraphs || []).forEach(function (p) {
        (p.lines || []).forEach(function (l) {
          (l.words || []).forEach(function (w) {
            if (!w.text || !w.bbox) return;
            if (typeof minConf === 'number' && w.confidence < minConf) return;
            out.push({ t: w.text, x0: w.bbox.x0, y0: w.bbox.y0, x1: w.bbox.x1, y1: w.bbox.y1, conf: w.confidence });
          });
        });
      });
    });
    return out;
  }

  // Spreadsheet rows (array of arrays) -> one token per cell
  function tokensFromSheet(rows) {
    var out = [];
    (rows || []).forEach(function (row, r) {
      (row || []).forEach(function (cell, c) {
        if (cell === null || cell === undefined || String(cell).trim() === '') return;
        out.push({ t: String(cell), x0: c * 200, x1: c * 200 + 180, y0: r * 20, y1: r * 20 + 14 });
      });
    });
    return out;
  }

  var api = {
    extract: extract,
    buildLines: buildLines,
    parseNumber: parseNumber,
    tokensFromPdfItems: tokensFromPdfItems,
    tokensFromOcrBlocks: tokensFromOcrBlocks,
    tokensFromSheet: tokensFromSheet,
    knowsLabel: knowsLabel,
    fields: Object.keys(FIELDS)
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.KryfsExtract = api;
})(typeof self !== 'undefined' ? self : this);
