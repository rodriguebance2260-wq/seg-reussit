import { getStore } from "@netlify/blobs";
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import DATA from "../data.mjs";

const ABC = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const lettres = (buf) => [...buf].map((x) => ABC[x % 32]).join("");
const signe = (id) => lettres(createHmac("sha256", process.env.CODE_SECRET).update(id).digest().subarray(0, 8));
const egal = (a, b) => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));
const json = (o, status = 200) => Response.json(o, { status, headers: { "cache-control": "no-store" } });

export default async (req) => {
  const { CODE_SECRET, ADMIN_SECRET } = process.env;
  if (!CODE_SECRET || CODE_SECRET.length < 16 || !ADMIN_SECRET || ADMIN_SECRET.length < 12)
    return json({ erreur: "Serveur non configuré." }, 500);
  if (req.method !== "POST") return json({ erreur: "Méthode refusée." }, 405);
  const o = await req.json().catch(() => ({}));

  if (o.action === "admin" || o.action === "creer") {
    if (!egal(String(o.secret), ADMIN_SECRET)) {
      await new Promise((r) => setTimeout(r, 1500));
      return json({ erreur: "Mot de passe incorrect." }, 401);
    }
    if (o.action === "admin") return json({ ok: true });
    const n = Math.min(Math.max(parseInt(o.n) || 5, 1), 1000);
    const codes = Array.from({ length: n }, () => {
      const id = lettres(randomBytes(6));
      return `SEG-${id}-${signe(id)}`;
    });
    return json({ codes });
  }

  if (o.action === "questions") {
    const m = /^SEG-([A-Z2-9]{6})-([A-Z2-9]{8})$/.exec(String(o.code));
    if (!m || !egal(m[2], signe(m[1]))) return json({ erreur: "Code invalide." }, 401);
    const device = String(o.device || "").slice(0, 64);
    if (!device) return json({ erreur: "Appareil inconnu." }, 400);
    const store = getStore({ name: "codes", consistency: "strong" });
    const f = (await store.get(m[1], { type: "json" })) || { date: Date.now(), devices: [] };
    if (Date.now() - f.date > 365 * 864e5) return json({ erreur: "Code expiré." }, 403);
    if (!f.devices.includes(device)) {
      if (f.devices.length >= 2) return json({ erreur: "Code déjà utilisé sur 2 appareils." }, 403);
      f.devices.push(device);
      await store.setJSON(m[1], f);
    }
    return json({ data: DATA });
  }
  return json({ erreur: "Demande inconnue." }, 400);
};

export const config = { path: "/api" };
