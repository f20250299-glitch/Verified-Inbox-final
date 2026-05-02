import 'dotenv/config';
import { ImapFlow } from 'imapflow';
import fs from 'fs';

async function testImap() {
    console.log("Testing IMAP connection to imap.gmail.com:993");
    const client = new ImapFlow({
      host: 'imap.gmail.com',
      port: 993,
      secure: true,
      auth: {
        user: process.env.GMAIL_ADDRESS as string,
        pass: process.env.GMAIL_APP_PASSWORD as string
      },
      logger: {
        debug: console.log,
        info: console.log,
        warn: console.warn,
        error: console.error
      }
    });

    try {
      console.log("Connecting...");
      await client.connect();
      console.log("Connected!");
      const lock = await client.getMailboxLock('INBOX');
      console.log("Lock acquired!");
      const status = await client.status('INBOX', { messages: true });
      console.log("Status:", status);
      lock.release();
      await client.logout();
    } catch (e) {
      console.error("Error:", e);
    }
}
testImap();
