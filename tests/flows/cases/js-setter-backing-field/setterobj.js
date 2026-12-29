import { exec } from 'child_process';
import express from 'express';
const app = express();
const job = { set command(v) { this._c = v; } };
function run(j) { exec(j._c); }
app.get('/a', (req, res) => { job.command = req.query.c; run(job); });
