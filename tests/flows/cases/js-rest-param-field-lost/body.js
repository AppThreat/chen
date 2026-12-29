import { exec } from 'child_process';
import express from 'express';
const app = express();
function run({ shell, ...others }) { exec(`${shell} ${others.cmd}`); }
app.post('/a', (req, res) => { const { name } = req.body; run({ shell: 'sh', cmd: name }); });
