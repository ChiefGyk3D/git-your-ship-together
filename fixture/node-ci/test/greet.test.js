import assert from "node:assert/strict";
import test from "node:test";
import { greet } from "../src/greet.js";

test("greet returns a formatted greeting", () => {
  assert.equal(greet("gyst"), "hello, gyst");
});
