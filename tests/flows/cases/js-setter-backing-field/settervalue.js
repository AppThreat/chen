import { exec } from 'child_process';
import express from 'express';
const app = express();
class Temp {
  set celsius(v) { this.f = v; }
}
app.get('/a', (req, res) => { const t = new Temp(); t.celsius = req.query.c; report(t); });
function report(t) { exec(t.f); }
