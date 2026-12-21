// Vercel serverless entry (experimental/unverified): forwards every request to the
// same handler used by the standalone server. Leads file storage is ephemeral on
// Vercel — set LEAD_WEBHOOK_URL so leads are delivered to durable storage.
import { createServer } from '../src/server.ts';
const server = createServer();
export default function handler(req: any, res: any) {
  server.emit('request', req, res);
}
