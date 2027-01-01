// Planted flaws. See flask_app.py for how the lines are marked.
const cp = require("child_process");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const axios = require("axios");
const express = require("express");
const { execFile } = require("child_process");
const db = require("./db");

const app = express();

app.get("/user", (req, res) => {
  db.query("SELECT * FROM users WHERE id = " + req.query.id, (error, rows) => res.json(rows)); // expect: CWE-89
});

app.get("/user2", async (req, res) => {
  const { name } = req.body;
  const sql = `SELECT * FROM users WHERE name = '${name}'`;
  const rows = await db.execute(sql); // expect: CWE-89
  res.json(rows);
});

app.get("/ping", (req, res) => {
  cp.exec("ping -c 1 " + req.query.host, (error, out) => res.json({ out })); // expect: CWE-78
});

app.get("/file", (req, res) => {
  const text = fs.readFileSync("/srv/files/" + req.query.name, "utf8"); // expect: CWE-22
  res.json({ text });
});

app.get("/hello", (req, res) => {
  res.send("<h1>" + req.query.name + "</h1>"); // expect: CWE-79
});

app.get("/fetch", async (req, res) => {
  const answer = await axios.get(req.query.url); // expect: CWE-918
  res.json(answer.data);
});

app.get("/go", (req, res) => {
  res.redirect(req.query.next); // expect: CWE-601
});

app.get("/eval", (req, res) => {
  res.json({ value: eval(req.query.code) }); // expect: CWE-94
});

app.get("/hash", (req, res) => {
  res.json({ hash: crypto.createHash("md5").update(req.query.password).digest("hex") }); // expect: CWE-327
});

function safeHandlers() {
  app.get("/safe/user", (req, res) => {
    db.query("SELECT * FROM users WHERE id = ?", [req.query.id], (error, rows) => res.json(rows));
  });
  app.get("/safe/number", (req, res) => {
    db.query("SELECT * FROM users WHERE id = " + Number(req.query.id), (error, rows) => res.json(rows));
  });
  app.get("/safe/ping", (req, res) => {
    execFile("uptime", [], (error, out) => res.json({ out }));
  });
  app.get("/safe/file", (req, res) => {
    res.sendFile(path.basename(req.query.name), { root: "/srv/files" });
  });
  app.get("/safe/go", (req, res) => {
    res.redirect("/home");
  });
}

safeHandlers();
