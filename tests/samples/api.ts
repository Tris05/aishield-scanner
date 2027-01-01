// TypeScript with several database libraries.
import { Pool } from "pg";
import { PrismaClient } from "@prisma/client";
import type { Request, Response } from "express";

const pool = new Pool();
const prisma = new PrismaClient();

export async function search(req: Request, res: Response) {
  const term = req.query.term as string;
  const rows = await pool.query(`SELECT * FROM items WHERE name LIKE '%${term}%'`); // expect: CWE-89
  res.json(rows);
}

export async function GET(request: globalThis.Request) {
  const { searchParams } = new URL(request.url);
  const id = searchParams.get("id");
  const rows = await prisma.$queryRawUnsafe(`SELECT * FROM items WHERE id = ${id}`); // expect: CWE-89
  return Response.json(rows);
}

export async function safeSearch(req: Request, res: Response) {
  const rows = await pool.query("SELECT * FROM items WHERE name = $1", [req.query.term]);
  res.json(rows);
}

export async function safePrisma(req: Request, res: Response) {
  const rows = await prisma.$queryRaw`SELECT * FROM items WHERE id = ${req.query.id}`;
  res.json(rows);
}
