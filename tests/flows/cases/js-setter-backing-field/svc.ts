import { exec } from 'child_process';
import express from 'express';
const app = express();
class Repo { private last = ''; set query(q: string) { this.last = q; } flush() { exec(this.last); } }
class Svc { constructor(private repo: Repo) {} go(v: string) { this.repo.query = v; this.repo.flush(); } }
app.get('/a', (req, res) => { new Svc(new Repo()).go(String(req.query.c)); });
