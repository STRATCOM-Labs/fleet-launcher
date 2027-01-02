// Sum the signed units of all posted stock movements for the requested depot.
// Each record is one movement. Multiple movements may share a batch ID.
export function sumPostedUnits(movements, depot) {
  let total = 0
  const batches = new Set()

  for (const movement of movements) {
    if (movement.depot !== depot || movement.status !== 'posted') continue
    if (batches.has(movement.batch)) continue
    batches.add(movement.batch)
    total += movement.units
  }

  return total
}
