// The PAI mark as geometry, so that the app icon and the menu bar item are drawn rather than stored:
// a solid ring with three nodes on it (upper left, upper right, bottom) around a filled centre.
//
// The numbers are those of the brand file (brand/pai-mark-white.svg in the PAI workspace), in its own
// units. The mark sits in a square box of BOX units; its ring is centred a little above the middle of
// the box, because the bottom node reaches lower than the two upper ones reach up.
export const BOX = 444;
const RING_CENTRE_Y = -16.2; // from the middle of the box; negative is up
const CENTRE_RADIUS = 72;
const RING_INNER = 172.5;
const RING_OUTER = 194.6;
const NODE_RADIUS = 35.19;
const NODE_DISTANCE = 184.9;
// Angles on the ring, measured from the positive x axis, y pointing down: bottom, upper left, upper right.
const NODES = [90, 210, 330].map((degrees) => {
  const a = (degrees * Math.PI) / 180;
  return [NODE_DISTANCE * Math.cos(a), NODE_DISTANCE * Math.sin(a)];
});

/** Whether the point (x, y), in box units from the middle of the box, lies on the mark. */
export function inMark(x, y) {
  const dy = y - RING_CENTRE_Y;
  const d = Math.hypot(x, dy);
  if (d <= CENTRE_RADIUS || (d >= RING_INNER && d <= RING_OUTER)) return true;
  return NODES.some(([nx, ny]) => Math.hypot(x - nx, dy - ny) <= NODE_RADIUS);
}
