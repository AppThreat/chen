import { exec } from 'child_process';
import express from 'express';
const app = express();
function run(o) { exec(o.a); }
app.get('/a', (req, res) => { const o = {}; o.a = req.query.c; run(o); });
