import { exec } from 'child_process';
import express from 'express';
const app = express();
function save({ id, ...data }) { exec(data.cmd); }
app.get('/a', (req, res) => { const dto = { id: 1 }; dto.cmd = req.query.c; save(dto); });
