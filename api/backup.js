import crypto from 'node:crypto';
import { initializeApp, getApps, cert } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import { getFirestore, FieldPath, Timestamp, GeoPoint, DocumentReference } from 'firebase-admin/firestore';

const OWNER_UID = 'UzIwO2gdBTPlITiv4T4Wn8nCayh2';
const ROOT_ALLOWED_COLLECTIONS = ['exams', 'mharo_config', 'omr_submissions', 'submissions'];
const DEFAULT_PAGE_SIZE = 100;
const MAX_PAGE_SIZE = 250;

function getFirebaseServices() {
  const projectId = process.env.FIREBASE_PROJECT_ID;
  const clientEmail = process.env.FIREBASE_CLIENT_EMAIL;
  const rawPrivateKey = process.env.FIREBASE_PRIVATE_KEY;

  if (!projectId || !clientEmail || !rawPrivateKey) {
    throw new Error('Server Configuration Missing: FIREBASE_PROJECT_ID, FIREBASE_CLIENT_EMAIL या FIREBASE_PRIVATE_KEY सेट नहीं है।');
  }

  const privateKey = rawPrivateKey.replace(/\\n/g, '\n');

  if (!getApps().length) {
    initializeApp({
      credential: cert({
        projectId,
        clientEmail,
        privateKey,
      }),
    });
  }

  return {
    auth: getAuth(),
    db: getFirestore(),
    signingSecret: crypto.createHash('sha256').update(privateKey).digest(),
  };
}

function createSignedCursor(payload, secret) {
  const json = JSON.stringify(payload);
  const b64 = Buffer.from(json, 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(b64).digest('base64url');
  return `${b64}.${sig}`;
}

function verifySignedCursor(cursorToken, expectedPath, secret) {
  if (!cursorToken || typeof cursorToken !== 'string' || !cursorToken.includes('.')) {
    throw new Error('Invalid Cursor: कर्सर प्रारूप अमान्य है।');
  }
  const [b64, sig] = cursorToken.split('.');
  const expectedSig = crypto.createHmac('sha256', secret).update(b64).digest('base64url');

  const sigBuf = Buffer.from(sig, 'utf8');
  const expBuf = Buffer.from(expectedSig, 'utf8');
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    throw new Error('Invalid Cursor: कर्सर हस्ताक्षर सत्यापित नहीं हुआ।');
  }

  const parsed = JSON.parse(Buffer.from(b64, 'base64url').toString('utf8'));
  if (parsed.path !== expectedPath || typeof parsed.lastDocId !== 'string' || !parsed.lastDocId) {
    throw new Error('Invalid Cursor: कर्सर इस Collection Path से मेल नहीं खाता।');
  }
  return parsed;
}

function validateCollectionPath(colPath) {
  if (!colPath || typeof colPath !== 'string') return false;
  const trimmed = colPath.trim();
  if (trimmed.startsWith('/') || trimmed.endsWith('/') || trimmed.includes('//')) return false;

  const segments = trimmed.split('/');
  if (segments.length % 2 === 0) return false;
  if (!ROOT_ALLOWED_COLLECTIONS.includes(segments[0])) return false;

  return segments.every((seg) => seg.length > 0 && seg !== '.' && seg !== '..');
}

function serializeFirestoreValue(val) {
  if (val === null || val === undefined) return val;

  if (val instanceof Timestamp || (typeof val.toDate === 'function' && typeof val.seconds === 'number')) {
    return {
      $mharoFirestoreType: 'Timestamp',
      iso: val.toDate().toISOString(),
      seconds: val.seconds,
      nanoseconds: val.nanoseconds,
    };
  }

  if (val instanceof GeoPoint || (typeof val.latitude === 'number' && typeof val.longitude === 'number' && Object.keys(val).length <= 2)) {
    return {
      $mharoFirestoreType: 'GeoPoint',
      latitude: val.latitude,
      longitude: val.longitude,
    };
  }

  if (val instanceof DocumentReference || (typeof val.path === 'string' && typeof val.firestore === 'object')) {
    return {
      $mharoFirestoreType: 'DocumentReference',
      path: val.path,
    };
  }

  if (Buffer.isBuffer(val) || val instanceof Uint8Array || typeof val.toBase64 === 'function') {
    const base64Str = typeof val.toBase64 === 'function' ? val.toBase64() : Buffer.from(val).toString('base64');
    return {
      $mharoFirestoreType: 'Bytes',
      base64: base64Str,
    };
  }

  if (Array.isArray(val)) {
    return val.map((item) => serializeFirestoreValue(item));
  }

  if (typeof val === 'object') {
    const out = {};
    for (const [key, v] of Object.entries(val)) {
      const safeKey = key === '$mharoFirestoreType' ? '$escaped__$mharoFirestoreType' : key;
      out[safeKey] = serializeFirestoreValue(v);
    }
    return out;
  }

  return val;
}

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
  res.setHeader('Pragma', 'no-cache');

  if (req.method !== 'GET') {
    return res.status(405).json({ ok: false, error: 'Method Not Allowed: केवल GET की अनुमति है।' });
  }

  try {
    const { auth, db, signingSecret } = getFirebaseServices();

    const authHeader = req.headers.authorization || '';
    if (!authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ ok: false, error: 'Unauthorized: Bearer Firebase ID Token अनिवार्य है।' });
    }
    const idToken = authHeader.slice(7).trim();

    const decodedToken = await auth.verifyIdToken(idToken, true);
    if (!decodedToken || decodedToken.uid !== OWNER_UID) {
      return res.status(403).json({ ok: false, error: 'Forbidden: केवल अधिकृत Owner Account को अनुमति है।' });
    }

    const colPath = typeof req.query.path === 'string' ? req.query.path.trim() : '';
    if (!validateCollectionPath(colPath)) {
      return res.status(400).json({
        ok: false,
        error: 'अमान्य Collection Path। केवल अनुमत Collections और उनकी Subcollections की अनुमति है।',
      });
    }

    const requestedLimit = Number.parseInt(String(req.query.limit || DEFAULT_PAGE_SIZE), 10);
    const pageSize = Number.isFinite(requestedLimit)
      ? Math.min(Math.max(requestedLimit, 1), MAX_PAGE_SIZE)
      : DEFAULT_PAGE_SIZE;

    const colRef = db.collection(colPath);
    let query = colRef.orderBy(FieldPath.documentId()).limit(pageSize);

    let exportSessionId = typeof req.query.sessionId === 'string' ? req.query.sessionId : crypto.randomUUID();
    if (req.query.cursor) {
      const cursorData = verifySignedCursor(String(req.query.cursor), colPath, signingSecret);
      exportSessionId = cursorData.sessionId || exportSessionId;
      query = query.startAfter(cursorData.lastDocId);
    }

    const snapshot = await query.get();
    const pageDocuments = [];

    for (const docSnap of snapshot.docs) {
      const subCols = await docSnap.ref.listCollections();
      const subcollectionNames = subCols.map((sc) => sc.id);

      pageDocuments.push({
        _id: docSnap.id,
        _path: docSnap.ref.path,
        data: serializeFirestoreValue(docSnap.data()),
        subcollectionNames,
      });
    }

    const hasMore = snapshot.docs.length === pageSize;
    const lastDoc = snapshot.docs[snapshot.docs.length - 1];
    const nextCursor = hasMore && lastDoc
      ? createSignedCursor(
          {
            path: colPath,
            lastDocId: lastDoc.id,
            sessionId: exportSessionId,
            issuedAt: Date.now(),
          },
          signingSecret
        )
      : null;

    const responsePayload = {
      ok: true,
      sessionId: exportSessionId,
      path: colPath,
      readTime: snapshot.readTime ? snapshot.readTime.toDate().toISOString() : new Date().toISOString(),
      pageCount: pageDocuments.length,
      hasMore,
      nextCursor,
      documents: pageDocuments,
    };

    const byteSize = Buffer.byteLength(JSON.stringify(responsePayload), 'utf8');
    if (byteSize > 4.0 * 1024 * 1024) {
      return res.status(413).json({
        ok: false,
        error: `Page आकार (${(byteSize / (1024 * 1024)).toFixed(2)} MB) 4.0 MB से अधिक है। कृपया छोटा pageSize (जैसे 25 या 50) चुनें।`,
      });
    }

    return res.status(200).json(responsePayload);
  } catch (err) {
    return res.status(500).json({
      ok: false,
      error: `Backup Page Error: ${err.message || 'Internal Server Error'}`,
    });
  }
}
  
