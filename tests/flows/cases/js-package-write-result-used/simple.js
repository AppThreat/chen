import { exec } from 'child_process';
import express from 'express';
import store from 'store';
const app = express();
app.get('/a', (req, res) => {
  store.set('k', req.query.cmd);
  exec(store.get('k'));
});
