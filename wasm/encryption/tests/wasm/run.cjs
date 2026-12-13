const { readFileSync } = require('node:fs');
const { prove } = require(process.argv[2]);

const inputs = JSON.parse(readFileSync(0, 'utf8'));
const ballot = prove(...inputs.map((hex) => Buffer.from(hex.slice(2), 'hex')));
process.stdout.write(ballot);
