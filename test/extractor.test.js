// Tests for extractor.js. All drawings here are made up: no real customer data.
// Run: npm test
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const X = require('../extractor.js');

// rows of cells -> one page of tokens laid out as a grid
function page(rows, source) {
  return [{ page: 1, source: source || 'text', tokens: X.tokensFromSheet(rows) }];
}
function val(r, f) { return r.fields[f] ? r.fields[f].value : null; }

test('reads label and value on the same line', () => {
  const r = X.extract(page([
    ['Core Weight (kg) : 1520.5'],
    ['No Load Loss : 1180 W'],
    ['Flux Density = 1.65 T'],
    ['Frequency 50 Hz']
  ]));
  assert.equal(val(r, 'cwt'), 1520.5);
  assert.equal(val(r, 'nll'), 1180);
  assert.equal(val(r, 'flux'), 1.65);
  assert.equal(val(r, 'freq'), 50);
  assert.deepEqual(r.missing, []);
});

test('reads values written under table headers', () => {
  const r = X.extract(page([
    ['Core Weight (kg)', 'No Load Loss (W)', 'Flux Density (T)'],
    ['2100', '1650', '1.6']
  ]));
  assert.equal(val(r, 'cwt'), 2100);
  assert.equal(val(r, 'nll'), 1650);
  assert.equal(val(r, 'flux'), 1.6);
});

test('understands other names for the same field', () => {
  const r = X.extract(page([
    ['Total weight of core : 980 kg'],
    ['Guaranteed loss : 760 W'],
    ['Bmax = 1.55 T']
  ]));
  assert.equal(val(r, 'cwt'), 980);
  assert.equal(val(r, 'nll'), 760);
  assert.equal(val(r, 'flux'), 1.55);
});

test('a field that is not on the drawing stays empty (never guessed)', () => {
  const r = X.extract(page([
    ['Core Weight : 1500 kg'],
    ['Flux Density : 1.7 T']
  ]));
  assert.equal(val(r, 'nll'), null);
  assert.deepEqual(r.missing, ['nll']);
});

test('specific loss in W/kg is not taken as No-Load Loss', () => {
  const r = X.extract(page([
    ['Core Weight : 1500 kg'],
    ['Core loss per kg : 0.92 W/kg']
  ]));
  assert.equal(val(r, 'nll'), null);
});

test('flux is calculated from Volts/Turn and net area only when no flux is written', () => {
  const r = X.extract(page([
    ['Volts / Turn : 20 V'],
    ['Net core area : 600 cm2'],
    ['Frequency : 50 Hz']
  ]));
  assert.equal(val(r, 'flux'), 1.502);
  assert.equal(r.fields.flux.status, 'check');
});

test('values that do not fit together are flagged for checking', () => {
  const r = X.extract(page([
    ['Core Weight : 100 kg'],
    ['No Load Loss : 5000 W'],
    ['Flux Density : 1.7 T']
  ]));
  assert.equal(r.fields.cwt.status, 'check');
  assert.equal(r.fields.nll.status, 'check');
  assert.equal(r.warnings.length, 1);
});

test('values read by OCR are always marked for checking', () => {
  const r = X.extract(page([
    ['Core Weight : 1500 kg'],
    ['No Load Loss : 1200 W'],
    ['Flux Density : 1.65 T']
  ], 'ocr'));
  assert.deepEqual(r.toCheck, ['cwt', 'nll', 'flux']);
});

test('finds the customer from the known customer list', () => {
  const r = X.extract(page([
    ['Sample Power Transformers Pvt Ltd'],
    ['Core Weight : 1500 kg']
  ]), { customers: ['Sample Power Transformers', 'Other Electricals'] });
  assert.equal(r.customer && r.customer.value, 'Sample Power Transformers');
});

test('parses numbers with thousands separators', () => {
  assert.equal(X.parseNumber('1,234.5'), 1234.5);
});

test('weight in pounds is converted to kg (unit in brackets after the number)', () => {
  const r = X.extract(page([['Total Core Weight : 13868[Lb]']]));
  assert.equal(val(r, 'cwt'), 6290.42);
});

test('weight in pounds is converted to kg (unit in the label)', () => {
  const r = X.extract(page([['Core Weight (LBS) 2000']]));
  assert.equal(val(r, 'cwt'), 907.18);
});

test('unit in brackets after rating and loss in kW', () => {
  const r = X.extract(page([['Rating : 4000[kVA]'], ['Po [kW] : 3.2']]));
  assert.equal(val(r, 'rating'), 4000);
  assert.equal(val(r, 'nll'), 3200);
});

test('European decimal comma in flux density', () => {
  const r = X.extract(page([['Flux Density : 1,699 T']]));
  assert.equal(val(r, 'flux'), 1.699);
});

test('flux written in Gauss is converted to Tesla', () => {
  const r = X.extract(page([['Flux Density (Gauss) : 16500']]));
  assert.equal(val(r, 'flux'), 1.65);
});

test('German labels', () => {
  const r = X.extract(page([['Eisen-Gewicht : 2500 kg'], ['Leerlaufverlust : 1900 W'], ['Induktion : 1.62 T'], ['Frequenz : 50 Hz']]));
  assert.equal(val(r, 'cwt'), 2500);
  assert.equal(val(r, 'nll'), 1900);
  assert.equal(val(r, 'flux'), 1.62);
  assert.equal(val(r, 'freq'), 50);
});

test('core area in square inches is converted to cm2', () => {
  const r = X.extract(page([['Net Core Area : 100 sq.in']]));
  assert.equal(val(r, 'area'), 645.16);
  assert.equal(r.fields.area.unit, 'cm2');
});

test('a number with a word in brackets is not read as a unit', () => {
  const r = X.extract(page([['No Load Loss : 4950 (Max)'], ['Core Weight : 4200 (approx)']]));
  assert.equal(val(r, 'nll'), 4950);
  assert.equal(val(r, 'cwt'), 4200);
});

test('OCR: a table border next to a number is not read as the digit 1', () => {
  // the value sits in the cell under its label, as on the drawing
  const r = X.extract(page([['Total Core Weight (kg)'], ['|3315.8']], 'ocr'));
  assert.equal(val(r, 'cwt'), 3315.8);
});

test('OCR: a decimal point read as a dash', () => {
  const r = X.extract(page([['Total Weight per set in Kg.', '9593-45']], 'ocr'));
  assert.equal(val(r, 'cwt'), 9593.45);
});

test('digital text: a dash between numbers is not turned into a decimal point', () => {
  const r = X.extract(page([['Total Core Weight (kg)'], ['3315-80']]));
  assert.equal(val(r, 'cwt'), null);
});

test('core construction: 5-limb / 5 legs is read, nothing guessed otherwise', () => {
  assert.equal(X.extract(page([['Core type : 5 limb'], ['Core Weight (kg) : 4000']])).limbs.value, 5);
  assert.equal(X.extract(page([['# of Legs: 5'], ['Core Weight (kg) : 4000']])).limbs.value, 5);
  assert.equal(X.extract(page([['THREE LEG CORE'], ['Core Weight (kg) : 900']])).limbs.value, 3);
  assert.equal(X.extract(page([['Core Weight (kg) : 4000'], ['No Load Loss : 3000 W']])).limbs, null);
  assert.equal(X.extract(page([['Item 25 limb clamp'], ['Core Weight (kg) : 4000']])).limbs, null);
});

// free-placed tokens: [text, x, y, width, conf]
function placed(list, source) {
  return [{ page: 1, source: source || 'text', tokens: list.map(([t, x, y, w, conf]) => ({ t, x0: x, x1: x + w, y0: y - 8, y1: y, conf })) }];
}

test('total weight beside another column header; it equals the sum of the part totals', () => {
  const r = X.extract(placed([
    ['LEG', 160, 20, 18], ['MAX', 220, 20, 18], ['TOTAL', 600, 20, 25], ['WT.=', 627, 20, 20], ['1723.09 KG', 653, 20, 45],
    ['TOTAL WT =', 110, 300, 45], ['300.45', 160, 300, 25],
    ['TOTAL WT =', 280, 300, 45], ['212.82', 325, 300, 25],
    ['TOTAL WT =', 440, 300, 45], ['346.35', 485, 300, 25],
    ['TOTAL WT =', 650, 300, 45], ['863.48', 720, 300, 25]
  ]));
  assert.equal(val(r, 'cwt'), 1723.09);
  assert.equal(r.fields.cwt.status, 'ok');
});

test('FREQ. header with the value under it', () => {
  assert.equal(val(X.extract(page([['FREQ.'], ['60']])), 'freq'), 60);
});

test('loss given at a flux: "max watt loss at 1.7 T = 2407 W", also wrapped to the next line', () => {
  let r = X.extract(page([['Max. watt loss including building factor at 1.7 T = 2407 W max']]));
  assert.equal(val(r, 'nll'), 2407);
  assert.equal(val(r, 'flux'), 1.7);
  r = X.extract(placed([
    ['3. MAX. WATT LOSS INCLUDING BUILDING FACTOR AT', 75, 460, 160], ['1.7 T =', 238, 460, 25],
    ['4. FOR YOKE STAMPINGS HOLE DETAILS, REFER DRG.', 75, 468, 200], ['2407', 328, 468, 18], ['W MAX', 350, 468, 25]
  ]));
  assert.equal(val(r, 'nll'), 2407);
  assert.equal(val(r, 'flux'), 1.7);
  // a loss per kg is not the no-load loss
  assert.equal(val(X.extract(page([['Watt loss per kg at 1.7 T = 1.05 W/kg']])), 'nll'), null);
});

test('OCR: "FD..1.467T" written together is the flux density', () => {
  assert.equal(val(X.extract(page([['LV Turn-25 FD..1.467T NL']], 'ocr')), 'flux'), 1.467);
});

test('OCR: unclear words are used only for a missing main value with its unit, and marked to check', () => {
  const r = X.extract(placed([
    ['NOTE', 50, 100, 25, 92], ['FD.', 100, 100, 14, 16], ['-1.467T', 118, 100, 30, 16],
    ['Core', 50, 140, 20, 95], ['Weight', 74, 140, 30, 95], ['(kg):', 108, 140, 22, 95], ['733.4', 134, 140, 25, 90]
  ], 'ocr'));
  assert.equal(val(r, 'flux'), 1.467);
  assert.equal(r.fields.flux.status, 'check');
  assert.equal(val(r, 'cwt'), 733.4);
  // no unit next to the unclear number: not used
  const r2 = X.extract(placed([['FD.', 100, 100, 14, 16], ['-1.467', 118, 100, 26, 16]], 'ocr'));
  assert.equal(val(r2, 'flux'), null);
});

test('core construction from the file name when the drawing does not say', () => {
  const r = X.extract(page([['Core Weight (kg) : 4000']]), { fileName: 'SAMPLE CHART-D CORE 5 LIMB (1).pdf' });
  assert.equal(r.limbs.value, 5);
  assert.equal(r.limbs.fromFile, true);
  // the drawing wins over the file name
  assert.equal(X.extract(page([['THREE LEG CORE']]), { fileName: 'core 5 limb.pdf' }).limbs.value, 3);
  assert.equal(X.extract(page([['Core Weight (kg) : 4000']]), { fileName: 'order 25 limbo.pdf' }).limbs, null);
});

test('names added by an admin are read; built-in names are known', () => {
  const rows = [['Lamination Wt. : 1520 kg'], ['Watt Loss Max = 1300 W']];
  assert.equal(val(X.extract(page(rows)), 'cwt'), null);
  const r = X.extract(page(rows), { extraLabels: { cwt: ['Lamination Wt'], nll: ['Watt Loss Max'] } });
  assert.equal(val(r, 'cwt'), 1520);
  assert.equal(val(r, 'nll'), 1300);
  // a name is plain text: signs in it are not pattern characters
  assert.equal(val(X.extract(page([['Lam. (Wt) = 980']]), { extraLabels: { cwt: ['Lam. (Wt)'] } }), 'cwt'), 980);
  assert.equal(X.knowsLabel('cwt', 'Core Weight'), true);
  assert.equal(X.knowsLabel('flux', 'FD'), true);
  assert.equal(X.knowsLabel('cwt', 'Lamination Wt'), false);
});
