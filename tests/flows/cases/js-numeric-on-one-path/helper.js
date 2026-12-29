import { exec } from 'child_process';
import express from 'express';
const app = express();
function norm(v, n) { if (n) return parseInt(v, 10); return v; }
app.get('/a', (req, res) => { exec('kill ' + norm(req.query.c, req.query.n)); });
