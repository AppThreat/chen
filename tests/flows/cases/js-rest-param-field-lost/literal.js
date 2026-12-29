import { exec } from 'child_process';
import express from 'express';
const app = express();
function run({ shell, ...others }) { exec(others.cmd); }
app.get('/a', (req, res) => { run({ shell: 'sh', cmd: req.query.c }); });
