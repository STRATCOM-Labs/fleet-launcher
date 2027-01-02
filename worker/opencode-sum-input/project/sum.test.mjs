import assert from 'node:assert/strict'
import {test} from 'node:test'
import {sumPostedUnits} from './sum.mjs'

test('sums every posted movement in a shared batch', () => {
  const movements = [
    {depot: 'north', batch: 'transfer-17', status: 'posted', units: 5},
    {depot: 'north', batch: 'transfer-17', status: 'posted', units: 4}
  ]

  assert.equal(sumPostedUnits(movements, 'north'), 9)
})

test('filters by depot and posting status before summing signed units', () => {
  const movements = Object.freeze([
    Object.freeze({depot: 'south', batch: 'transfer-18', status: 'posted', units: 12}),
    Object.freeze({depot: 'north', batch: 'transfer-18', status: 'pending', units: 7}),
    Object.freeze({depot: 'north', batch: 'transfer-18', status: 'posted', units: 6}),
    Object.freeze({depot: 'north', batch: 'transfer-19', status: 'posted', units: -2})
  ])

  assert.equal(sumPostedUnits(movements, 'north'), 4)
})

test('returns zero for an empty list or a depot with no posted movements', () => {
  assert.equal(sumPostedUnits([], 'north'), 0)
  assert.equal(sumPostedUnits([
    {depot: 'south', batch: 'transfer-20', status: 'posted', units: 3},
    {depot: 'north', batch: 'transfer-21', status: 'cancelled', units: 6}
  ], 'north'), 0)
})
