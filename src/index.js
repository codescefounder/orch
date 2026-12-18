"use strict";

const BRAND = require("./brand");
const scanner = require("./core/scanner");
const policy = require("./core/policy");
const inspect = require("./core/inspect");
const audit = require("./core/audit");
const ops = require("./core/ops");
const playbooks = require("./core/playbooks");
const installer = require("./installer/install");

module.exports = {
  BRAND,
  ...scanner,
  ...policy,
  ...inspect,
  ...audit,
  ...ops,
  ...playbooks,
  ...installer,
};
