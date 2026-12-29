"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.strip = void 0;
const child_process_1 = require("node:child_process");
const express_1 = __importDefault(require("express"));
const app = (0, express_1.default)();
const strip = (text) => {
    const next = text.replace('..', '');
    return next === text ? text : (0, exports.strip)(next);
};
exports.strip = strip;
app.get('/a', (req, res) => {
    const dir = (0, exports.strip)(req.query.dir);
    (0, child_process_1.exec)('ls ' + dir);
    res.end();
});
app.get('/b', (req, res) => {
    child_process_1.exec('ls ' + (0, exports.strip)(req.query.dir));
    res.end();
});
