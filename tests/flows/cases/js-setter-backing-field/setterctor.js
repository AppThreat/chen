import { exec } from 'child_process';
import express from 'express';
const app = express();
class J {
  constructor(v) { this.command = v; }
  set command(v) { this._command = v.trim(); }
}
function run(j) { exec(j._command); }
app.get('/a', (req, res) => { run(new J(req.query.c)); });
