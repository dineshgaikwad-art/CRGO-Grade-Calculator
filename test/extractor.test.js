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
