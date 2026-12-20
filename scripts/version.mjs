// Run from the repository root. Read, validate a release tag, or bump just one component.
import { readFileSync, writeFileSync } from "node:fs";

const [component, option, argument] = process.argv.slice(2);
if (component !== "server") throw Error("Expected server");
const cargo = "crates/server/Cargo.toml";
const lock = "Cargo.lock";
const crate = "tiscord-server";
const files = new Map();
function read(path) {
  const text = readFileSync(path, "utf8");
  files.set(path, text);
  return text;
}
const version = read(cargo).match(/^version = "([^"]+)"$/m)?.[1];
const semver = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-(?:[0-9A-Za-z-]+\.)*[0-9A-Za-z-]+)?$/;
if (!semver.test(version)) throw Error(`Invalid version in ${cargo}`);
const entry = new RegExp(`^name = "${crate}"\\r?\\nversion = "([^"]+)"`, "m");
if (read(lock).match(entry)?.[1] !== version) throw Error(`Version mismatch in ${lock}`);
if (option === "--tag") {
  const expected = `${component}-v${version}`;
  if (argument !== expected && argument !== "v" + version) throw Error(`Expected ${expected} or v${version}`);
} else if (option === "--set") {
  if (!semver.test(argument)) throw Error("Expected a release version such as 0.4.0 or 0.4.0-dev.1");
  for (const [path, text] of files) {
    let updated;
    if (path === lock) updated = text.replace(entry, match => match.replace(version, argument));
    else updated = text.replace(/^version = "[^"]+"$/m, `version = "${argument}"`);
    files.set(path, updated);
  }
  for (const [path, text] of files) writeFileSync(path, text);
} else if (option) throw Error("Expected --tag or --set");
console.log(option === "--set" ? argument : version);
