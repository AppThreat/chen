import { exec } from 'child_process';
import express from 'express';
const app = express();
class J { set command(v) { this._c = v; } }
function run(j) { exec(j._c); }
app.get('/a', (req, res) => { const j = new J(); j.command = req.query.c; run(j); });
