import crypto from 'node:crypto';

const DEFAULT_SPREADSHEET_ID = '1vr0N_WX8yjVZgNLOzgz4cDXe20Y5fXUk_yitGro8sgs';
const DEFAULT_CALENDAR_ID = '15ad649b7dc018b8eedd21b18a7ed9af3d908f0af9b4a1f20917ee33e90cf4b1@group.calendar.google.com';
const TIMEZONE = process.env.TIMEZONE || 'Africa/Cairo';
const SPREADSHEET_ID = process.env.SPREADSHEET_ID || DEFAULT_SPREADSHEET_ID;
const SHARED_CALENDAR_ID = process.env.SHARED_CALENDAR_ID || DEFAULT_CALENDAR_ID;

const SHEETS = {
  TASKS: 'Tasks',
  TEAMS: 'Teams',
  MEMBERS: 'Members',
  EVENTS: 'Events',
  ANNOUNCEMENTS: 'Announcements',
  STRIKES: 'Strikes',
  SEMESTERS: 'Semesters',
  SETTINGS: 'Settings',
  ARCHIVE_TASKS: 'Archive_Tasks',
  ARCHIVE_EVENTS: 'Archive_Events',
  ARCHIVE_STRIKES: 'Archive_Strikes',
  ARCHIVE_ANNOUNCEMENTS: 'Archive_Announcements',
  WHATSAPP_LOGS: 'WhatsApp_Logs',
};

const SHEET_HEADERS = {
  [SHEETS.ANNOUNCEMENTS]: ['ID', 'Title', 'Content', 'Author', 'Date', 'Expiry'],
  [SHEETS.STRIKES]: ['ID', 'MemberName', 'Reason', 'Date', 'AddedBy', 'Weight'],
  [SHEETS.SEMESTERS]: ['ID', 'Name', 'StartDate', 'EndDate', 'Status', 'ArchivedAt', 'ArchivedBy', 'TasksCount', 'EventsCount', 'StrikesCount', 'AnnouncementsCount'],
  [SHEETS.SETTINGS]: ['Key', 'Value'],
  [SHEETS.ARCHIVE_TASKS]: ['Semester', 'ArchivedAt', 'ArchivedBy', 'ID', 'Title', 'Team', 'Members', 'Status', 'Priority', 'Deadline', 'FileLink', 'CreatedAt', 'Notes', 'RequestedBy', 'DoneDate', 'EventID'],
  [SHEETS.ARCHIVE_EVENTS]: ['Semester', 'ArchivedAt', 'ArchivedBy', 'ID', 'Title', 'Team', 'Date', 'Status', 'Time', 'Location', 'Description', 'EndDate', 'CalendarId', 'Category'],
  [SHEETS.ARCHIVE_STRIKES]: ['Semester', 'ArchivedAt', 'ArchivedBy', 'ID', 'MemberName', 'Reason', 'Date', 'AddedBy', 'Weight'],
  [SHEETS.ARCHIVE_ANNOUNCEMENTS]: ['Semester', 'ArchivedAt', 'ArchivedBy', 'ID', 'Title', 'Content', 'Author', 'Date', 'Expiry'],
  [SHEETS.WHATSAPP_LOGS]: ['Timestamp', 'Recipient Phone', 'Status', 'Message'],
};

const OFFICIAL_TEAMS = [
  'Executive Board',
  'Internal Operations',
  'Media',
  'Entertainment',
  'Sports',
  'Community Outreach',
  'Charity',
];

let cachedToken = { accessToken: '', expiresAt: 0 };
let cachedSheetMeta = { titles: new Set(), fetchedAt: 0 };

function getServiceAccountCreds() {
  if (process.env.GOOGLE_SERVICE_ACCOUNT_JSON) {
    const raw = process.env.GOOGLE_SERVICE_ACCOUNT_JSON.trim();
    const parsed = JSON.parse(raw);
    if (!parsed.client_email || !parsed.private_key) {
      throw new Error('GOOGLE_SERVICE_ACCOUNT_JSON is missing client_email or private_key.');
    }
    return {
      clientEmail: parsed.client_email,
      privateKey: parsed.private_key.replace(/\\n/g, '\n'),
    };
  }
  const clientEmail = (process.env.GOOGLE_CLIENT_EMAIL || '').trim();
  const privateKey = (process.env.GOOGLE_PRIVATE_KEY || '').replace(/\\n/g, '\n').trim();
  if (clientEmail && privateKey) {
    return { clientEmail, privateKey };
  }
  throw new Error('Missing GOOGLE_SERVICE_ACCOUNT_JSON environment variable in Vercel.');
}

function base64Url(input) {
  return Buffer.from(input)
    .toString('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
}

async function getAccessToken() {
  const now = Math.floor(Date.now() / 1000);
  if (cachedToken.accessToken && cachedToken.expiresAt - 60 > now) {
    return cachedToken.accessToken;
  }
  const { clientEmail, privateKey } = getServiceAccountCreds();
  const header = base64Url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const claim = base64Url(JSON.stringify({
    iss: clientEmail,
    scope: [
      'https://www.googleapis.com/auth/spreadsheets',
      'https://www.googleapis.com/auth/calendar',
    ].join(' '),
    aud: 'https://oauth2.googleapis.com/token',
    iat: now,
    exp: now + 3600,
  }));
  const signingInput = `${header}.${claim}`;
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(signingInput);
  signer.end();
  const signature = signer.sign(privateKey, 'base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');

  const res = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
      assertion: `${signingInput}.${signature}`,
    }),
  });
  const data = await res.json();
  if (!res.ok || !data.access_token) {
    throw new Error(`Google OAuth error: ${data.error_description || data.error || res.status}`);
  }
  cachedToken = {
    accessToken: data.access_token,
    expiresAt: now + (Number(data.expires_in) || 3600),
  };
  return cachedToken.accessToken;
}

async function gFetch(url, options = {}) {
  const token = await getAccessToken();
  const res = await fetch(url, {
    ...options,
    headers: {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
      ...(options.headers || {}),
    },
  });
  if (res.status === 204) return null;
  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }
  if (!res.ok) {
    const msg = (data && data.error && (data.error.message || data.error)) || `HTTP ${res.status}`;
    throw new Error(String(msg));
  }
  return data;
}

const SHEETS_BASE = `https://sheets.googleapis.com/v4/spreadsheets/${encodeURIComponent(SPREADSHEET_ID)}`;

function qSheet(name) {
  return `'${String(name).replace(/'/g, "''")}'`;
}

async function ensureSheetsExist() {
  const now = Date.now();
  if (cachedSheetMeta.titles.size > 0 && now - cachedSheetMeta.fetchedAt < 30000) {
    return;
  }
  const meta = await gFetch(`${SHEETS_BASE}?fields=sheets.properties(title,sheetId)`);
  const existing = new Map();
  (meta.sheets || []).forEach((s) => {
    existing.set(s.properties.title, s.properties.sheetId);
  });

  const missing = Object.keys(SHEET_HEADERS).filter((name) => !existing.has(name));
  if (missing.length > 0) {
    await gFetch(`${SHEETS_BASE}:batchUpdate`, {
      method: 'POST',
      body: JSON.stringify({
        requests: missing.map((title) => ({
          addSheet: { properties: { title } },
        })),
      }),
    });
    const valueData = missing.map((name) => ({
      range: `${qSheet(name)}!A1`,
      values: [SHEET_HEADERS[name]],
    }));
    await gFetch(`${SHEETS_BASE}/values:batchUpdate`, {
      method: 'POST',
      body: JSON.stringify({
        valueInputOption: 'USER_ENTERED',
        data: valueData,
      }),
    });
    missing.forEach((name) => existing.set(name, true));
  }
  cachedSheetMeta = { titles: new Set(existing.keys()), ids: existing, fetchedAt: Date.now() };
}

async function getSheetId(name) {
  await ensureSheetsExist();
  if (cachedSheetMeta.ids && typeof cachedSheetMeta.ids.get(name) === 'number') {
    return cachedSheetMeta.ids.get(name);
  }
  const meta = await gFetch(`${SHEETS_BASE}?fields=sheets.properties(title,sheetId)`);
  const map = new Map();
  (meta.sheets || []).forEach((s) => map.set(s.properties.title, s.properties.sheetId));
  cachedSheetMeta = { titles: new Set(map.keys()), ids: map, fetchedAt: Date.now() };
  return map.get(name);
}

async function readSheet(name) {
  const data = await gFetch(`${SHEETS_BASE}/values/${encodeURIComponent(`${qSheet(name)}!A2:Z`)}`);
  return Array.isArray(data?.values) ? data.values : [];
}

async function batchReadSheets(names) {
  const ranges = names.map((n) => `ranges=${encodeURIComponent(`${qSheet(n)}!A2:Z`)}`).join('&');
  const data = await gFetch(`${SHEETS_BASE}/values:batchGet?${ranges}`);
  const out = {};
  names.forEach((n, i) => {
    out[n] = Array.isArray(data?.valueRanges?.[i]?.values) ? data.valueRanges[i].values : [];
  });
  return out;
}

async function appendRows(name, rows) {
  if (!rows || !rows.length) return;
  await gFetch(
    `${SHEETS_BASE}/values/${encodeURIComponent(`${qSheet(name)}!A1`)}:append?valueInputOption=USER_ENTERED&insertDataOption=INSERT_ROWS`,
    {
      method: 'POST',
      body: JSON.stringify({ values: rows }),
    }
  );
}

async function updateRange(range, values) {
  await gFetch(
    `${SHEETS_BASE}/values/${encodeURIComponent(range)}?valueInputOption=USER_ENTERED`,
    {
      method: 'PUT',
      body: JSON.stringify({ values }),
    }
  );
}

async function clearSheetKeepHeaders(name) {
  await gFetch(`${SHEETS_BASE}/values/${encodeURIComponent(`${qSheet(name)}!A2:Z`)}:clear`, {
    method: 'POST',
  });
}

async function deleteRowByIndex(sheetName, rowIndex1Based) {
  const sheetId = await getSheetId(sheetName);
  if (typeof sheetId !== 'number') return;
  await gFetch(`${SHEETS_BASE}:batchUpdate`, {
    method: 'POST',
    body: JSON.stringify({
      requests: [{
        deleteDimension: {
          range: {
            sheetId,
            dimension: 'ROWS',
            startIndex: rowIndex1Based - 1,
            endIndex: rowIndex1Based,
          },
        },
      }],
    }),
  });
}

function findRowIndex(rows, id) {
  const target = String(id || '').trim();
  for (let i = 0; i < rows.length; i++) {
    if (String(rows[i][0] || '').trim() === target) {
      return { rowIndex: i + 2, row: rows[i] };
    }
  }
  return null;
}

function nextId(rows, prefix) {
  const nums = rows
    .map((r) => String(r[0] || ''))
    .filter((id) => id.startsWith(prefix))
    .map((id) => Number(id.slice(prefix.length)))
    .filter((n) => !Number.isNaN(n));
  return prefix + ((nums.length ? Math.max(...nums) : 0) + 1);
}

function sanitize(v) {
  return String(v ?? '').trim();
}

function validateRequired(v, label) {
  if (!v || !String(v).trim()) throw new Error(`${label} is required.`);
}

function normalizeTaskStatus(s) {
  const st = String(s || '').trim().toLowerCase();
  if (st === 'done') return 'Done';
  if (st === 'pending approval') return 'Pending Approval';
  return 'To Do';
}

function parseDateSafe(v) {
  if (!v) return null;
  if (v instanceof Date) return Number.isNaN(v.getTime()) ? null : v;
  const s = String(v).trim();
  if (!s) return null;
  const iso = s.match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (iso) {
    return new Date(`${iso[1]}-${iso[2]}-${iso[3]}T12:00:00Z`);
  }
  const d = new Date(s);
  return Number.isNaN(d.getTime()) ? null : d;
}

function toISODate(v) {
  const d = parseDateSafe(v);
  if (!d) return '';
  return new Intl.DateTimeFormat('en-CA', {
    timeZone: TIMEZONE,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
  }).format(d);
}

function formatDateShort(v) {
  const d = parseDateSafe(v);
  if (!d) return '';
  return new Intl.DateTimeFormat('en-US', {
    timeZone: TIMEZONE,
    month: 'short',
    day: 'numeric',
    year: 'numeric',
  }).format(d);
}

function formatDateTime(v) {
  const d = parseDateSafe(v);
  if (!d) return '';
  return new Intl.DateTimeFormat('en-US', {
    timeZone: TIMEZONE,
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
    hour12: true,
  }).format(d);
}

function normalizeTime(v) {
  if (!v) return '';
  const s = String(v).trim();
  const hm = s.match(/^(\d{1,2}):(\d{2})(?::\d{2})?\s*(AM|PM)?$/i);
  if (hm) {
    let h = parseInt(hm[1], 10);
    const m = hm[2];
    const ap = hm[3] ? hm[3].toUpperCase() : '';
    if (ap === 'PM' && h < 12) h += 12;
    if (ap === 'AM' && h === 12) h = 0;
    if (h >= 0 && h <= 23) return String(h).padStart(2, '0') + ':' + m;
  }
  const d = parseDateSafe(s);
  if (!d) return '';
  return new Intl.DateTimeFormat('en-GB', {
    timeZone: TIMEZONE,
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  }).format(d);
}

function detectUniversityCategory(title) {
  const t = String(title || '').toLowerCase();
  if (/exam|midterm|final|quiz|test|امتحان|اختبار|ميدتيرم|فاينال|فاينل/.test(t)) return 'Exam';
  if (/holiday|vacation|break|eid|day off|no class|إجازة|اجازة|عطلة|عيد/.test(t)) return 'Holiday';
  if (/registration|deadline|academic|orientation|lecture|تسجيل|دراسة|أكاديمي|اكاديمي/.test(t)) return 'Academic';
  return 'University Event';
}

function isTeamHeadRole(role, accessLevel) {
  const r = String(role || '').toLowerCase().trim();
  const a = String(accessLevel || '').toLowerCase().trim();
  return a === 'head' || r.includes('head');
}

function padRow(row, len) {
  const out = row.slice(0, len);
  while (out.length < len) out.push('');
  return out;
}

async function getSettingsMap() {
  const rows = await readSheet(SHEETS.SETTINGS);
  const map = {};
  rows.forEach((r) => {
    if (r[0]) map[String(r[0]).trim()] = String(r[1] ?? '').trim();
  });
  return map;
}

async function setSetting(key, value) {
  const rows = await readSheet(SHEETS.SETTINGS);
  const found = findRowIndex(rows, key);
  if (found) {
    await updateRange(`${qSheet(SHEETS.SETTINGS)}!A${found.rowIndex}:B${found.rowIndex}`, [[key, value]]);
  } else {
    await appendRows(SHEETS.SETTINGS, [[key, value]]);
  }
}

function defaultSemesterName() {
  const now = new Date();
  const month = now.getMonth() + 1;
  const year = now.getFullYear();
  if (month >= 9 || month === 1) return `Fall ${month === 1 ? year - 1 : year}`;
  if (month >= 2 && month <= 6) return `Spring ${year}`;
  return `Summer ${year}`;
}

async function getCurrentSemesterName(settings) {
  const s = settings || (await getSettingsMap());
  return s.CURRENT_SEMESTER || process.env.CURRENT_SEMESTER || defaultSemesterName();
}

async function getMemberByEmail(email, existingRows) {
  const clean = String(email || '').toLowerCase().trim();
  if (!clean) return null;
  const rows = existingRows || (await readSheet(SHEETS.MEMBERS));
  for (const r of rows) {
    if (String(r[5] || '').toLowerCase().trim() === clean) {
      return {
        id: String(r[0] || ''),
        name: String(r[1] || '').trim(),
        team: String(r[2] || '').trim(),
        role: String(r[3] || 'Member').trim(),
        phone: String(r[4] || '').trim(),
        email: clean,
        accessLevel: String(r[6] || 'General').trim(),
      };
    }
  }
  return null;
}

async function getPhonesForMembers(memberNamesString) {
  const names = String(memberNamesString || '')
    .split(',')
    .map((n) => n.trim().toLowerCase())
    .filter(Boolean);
  const rows = await readSheet(SHEETS.MEMBERS);
  return [...new Set(
    rows
      .filter((r) => names.includes(String(r[1] || '').toLowerCase().trim()) && r[4])
      .map((r) => String(r[4]).trim())
  )];
}

async function getPhonesForTeam(teamName) {
  if (!teamName || String(teamName).toLowerCase() === 'university') return [];
  const rows = await readSheet(SHEETS.MEMBERS);
  return [...new Set(
    rows
      .filter((r) => String(r[2] || '').trim() === teamName && r[4])
      .map((r) => String(r[4]).trim())
  )];
}

async function getAdminPhones() {
  const rows = await readSheet(SHEETS.MEMBERS);
  return [...new Set(
    rows
      .filter((r) => {
        const role = String(r[3] || '').toLowerCase();
        const access = String(r[6] || '').toLowerCase();
        return (access === 'admin' || role.includes('president')) && r[4];
      })
      .map((r) => String(r[4]).trim())
  )];
}

async function sendWhatsAppNotification(phones, textMessage) {
  const apiKey = (process.env.WAAPI_API_KEY || '').trim();
  if (!apiKey || !phones || phones.length === 0) return;
  const instanceId = (process.env.WAAPI_INSTANCE_ID || '107682').trim();
  const validPhones = [...new Set(phones)].filter((p) => p && String(p).trim() !== '');
  if (!validPhones.length) return;

  const url = `https://waapi.app/api/v1/instances/${instanceId}/client/action/send-message`;
  const logs = [];
  for (const phone of validPhones) {
    let cleanPhone = String(phone).replace('+', '').trim();
    if (!cleanPhone.includes('@c.us')) cleanPhone = `${cleanPhone}@c.us`;
    let status = 'Success';
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers: {
          accept: 'application/json',
          'content-type': 'application/json',
          authorization: `Bearer ${apiKey}`,
        },
        body: JSON.stringify({ chatId: cleanPhone, message: textMessage }),
      });
      if (!res.ok) status = `Failed: ${await res.text()}`;
    } catch (e) {
      status = `Error: ${e.message}`;
    }
    logs.push([new Date().toISOString(), cleanPhone, status, textMessage]);
  }
  try {
    await appendRows(SHEETS.WHATSAPP_LOGS, logs);
  } catch {
    // Non-fatal
  }
}

async function pullCalendarEvents(existingEventsRows, archivedEventsRows, settings) {
  if (!SHARED_CALENDAR_ID) return existingEventsRows;
  try {
    const existingCalIds = new Set(existingEventsRows.map((r) => String(r[9] || '').trim()).filter(Boolean));
    const archivedCalIds = new Set(archivedEventsRows.map((r) => String(r[12] || '').trim()).filter(Boolean));
    const semStartStr = (settings && settings.CURRENT_SEMESTER_START) || '';

    const now = Date.now();
    const timeMin = new Date(now - 30 * 86400000).toISOString();
    const timeMax = new Date(now + 180 * 86400000).toISOString();
    const url = `https://www.googleapis.com/calendar/v3/calendars/${encodeURIComponent(SHARED_CALENDAR_ID)}/events?singleEvents=true&orderBy=startTime&timeMin=${encodeURIComponent(timeMin)}&timeMax=${encodeURIComponent(timeMax)}`;
    const calData = await gFetch(url);
    const items = Array.isArray(calData?.items) ? calData.items : [];
    const newRows = [];
    const working = existingEventsRows.slice();

    for (const ev of items) {
      const calId = String(ev.id || '').trim();
      if (!calId || existingCalIds.has(calId) || archivedCalIds.has(calId)) continue;
      if (ev.status === 'cancelled') continue;

      const isAllDay = Boolean(ev.start?.date);
      const dateStr = isAllDay ? ev.start.date : toISODate(ev.start?.dateTime);
      if (semStartStr && dateStr && dateStr < semStartStr) continue;

      let endDateStr = dateStr;
      if (isAllDay && ev.end?.date) {
        const endD = new Date(`${ev.end.date}T12:00:00Z`);
        endD.setUTCDate(endD.getUTCDate() - 1);
        endDateStr = endD.toISOString().slice(0, 10);
      } else if (ev.end?.dateTime) {
        endDateStr = toISODate(ev.end.dateTime);
      }
      const timeStr = isAllDay ? '10:00' : normalizeTime(ev.start?.dateTime) || '10:00';
      const title = sanitize(ev.summary || 'University Event');
      const autoCategory = detectUniversityCategory(title);
      const id = nextId(working, 'EV-');
      const row = [id, title, 'university', dateStr, 'Approved', timeStr, sanitize(ev.location), sanitize(ev.description), endDateStr, calId, autoCategory];
      newRows.push(row);
      working.push(row);
      existingCalIds.add(calId);
    }

    if (newRows.length > 0) {
      await appendRows(SHEETS.EVENTS, newRows);
      return working;
    }
  } catch (e) {
    // Non-fatal (e.g., if Calendar API not enabled or calendar not shared yet)
    console.error('Calendar sync skipped:', e.message);
  }
  return existingEventsRows;
}

function addDaysISO(dateISO, days) {
  const d = new Date(`${dateISO}T12:00:00Z`);
  d.setUTCDate(d.getUTCDate() + days);
  return d.toISOString().slice(0, 10);
}

async function createCalendarEvent(data, isUniversity, category, cleanLocation, cleanTime, startDateISO, endDateISO) {
  if (!SHARED_CALENDAR_ID) return '';
  try {
    const desc = isUniversity
      ? `University — ${category}\n\n${data.description || ''}`
      : `Team: ${data.team}\n\n${data.description || ''}`;
    const makeAllDay = (endDateISO && endDateISO !== startDateISO) || (isUniversity && (category === 'Holiday' || category === 'Exam'));
    const body = makeAllDay
      ? {
          summary: sanitize(data.title),
          location: cleanLocation,
          description: desc,
          start: { date: startDateISO },
          end: { date: addDaysISO(endDateISO || startDateISO, 1) },
        }
      : {
          summary: sanitize(data.title),
          location: cleanLocation,
          description: desc,
          start: { dateTime: `${startDateISO}T${cleanTime}:00`, timeZone: TIMEZONE },
          end: {
            dateTime: new Date(new Date(`${startDateISO}T${cleanTime}:00`).getTime() + 2 * 3600000).toISOString().slice(0, 19),
            timeZone: TIMEZONE,
          },
        };
    const created = await gFetch(
      `https://www.googleapis.com/calendar/v3/calendars/${encodeURIComponent(SHARED_CALENDAR_ID)}/events`,
      { method: 'POST', body: JSON.stringify(body) }
    );
    return created?.id || '';
  } catch (e) {
    console.error('Calendar create error:', e.message);
    return '';
  }
}

async function checkEventConflicts(eventsRows, dateStr, timeStr, location, team, ignoreEventId = null, endDateStr = '') {
  const targetTeam = String(team || '').trim();
  if (targetTeam.toLowerCase() === 'university') return null;
  const targetStart = toISODate(dateStr);
  const targetEnd = endDateStr ? toISODate(endDateStr) : targetStart;
  const targetLoc = String(location || '').trim().toLowerCase();
  const targetTime = normalizeTime(timeStr) || '10:00';

  for (const ev of eventsRows) {
    if (ignoreEventId && String(ev[0]) === String(ignoreEventId)) continue;
    if (String(ev[4]) !== 'Approved') continue;
    const evStart = toISODate(ev[3]);
    const evEnd = ev[8] ? toISODate(ev[8]) : evStart;
    if (!(targetStart <= evEnd && evStart <= targetEnd)) continue;

    const evTeam = String(ev[2] || '').trim();
    if (evTeam.toLowerCase() === 'university') {
      const cat = String(ev[10] || '').trim() || detectUniversityCategory(ev[1]);
      if (cat === 'Holiday' || cat === 'Exam') {
        return `University ${cat}: '${ev[1]}' is scheduled during this date (${evStart}${evEnd !== evStart ? ' to ' + evEnd : ''}).`;
      }
      continue;
    }

    if (evStart === targetStart) {
      if (targetLoc && String(ev[6] || '').trim().toLowerCase() === targetLoc && normalizeTime(ev[5]) === targetTime) {
        return `Location '${location}' is already booked at ${targetTime}.`;
      }
      if (evTeam === targetTeam) {
        return `Team '${targetTeam}' already has an approved event on this date.`;
      }
    }
  }
  return null;
}

const API_HANDLERS = {
  async getSystemDataForAdmin(clientEmail) {
    await ensureSheetsExist();
    const data = await batchReadSheets([
      SHEETS.TASKS,
      SHEETS.MEMBERS,
      SHEETS.EVENTS,
      SHEETS.ANNOUNCEMENTS,
      SHEETS.STRIKES,
      SHEETS.SEMESTERS,
      SHEETS.ARCHIVE_EVENTS,
      SHEETS.SETTINGS,
    ]);

    const settings = {};
    data[SHEETS.SETTINGS].forEach((r) => {
      if (r[0]) settings[String(r[0]).trim()] = String(r[1] ?? '').trim();
    });

    const eventsData = await pullCalendarEvents(data[SHEETS.EVENTS], data[SHEETS.ARCHIVE_EVENTS], settings);
    const tasksData = data[SHEETS.TASKS];
    const membersData = data[SHEETS.MEMBERS];
    const announcementsData = data[SHEETS.ANNOUNCEMENTS];
    const strikesData = data[SHEETS.STRIKES];

    const email = String(clientEmail || '').toLowerCase().trim();
    let currentUser = { name: email ? email.split('@')[0] : 'Guest', role: 'Member', team: '', email };
    if (email) {
      const found = await getMemberByEmail(email, membersData);
      if (found) {
        currentUser = {
          id: found.id,
          name: found.name,
          team: found.team,
          role: found.role,
          email: found.email,
          accessLevel: found.accessLevel,
          isHead: isTeamHeadRole(found.role, found.accessLevel),
        };
      }
    }

    const memberStrikesCount = {};
    strikesData.forEach((row) => {
      const mName = String(row[1] || '').trim();
      const weight = parseFloat(row[5]) || 1;
      memberStrikesCount[mName] = (memberStrikesCount[mName] || 0) + weight;
    });

    const tasks = { todo: [], done: [], pendingApproval: [] };
    const memberTaskCount = {};
    const activeTasksList = [];

    tasksData.forEach((row) => {
      const task = {
        id: String(row[0] || ''),
        title: String(row[1] || ''),
        team: String(row[2] || ''),
        member: String(row[3] || ''),
        status: normalizeTaskStatus(row[4]),
        priority: String(row[5] || 'Medium'),
        deadline: formatDateShort(row[6]),
        deadlineISO: toISODate(row[6]),
        fileLink: String(row[7] || ''),
        notes: String(row[9] || ''),
        requestedBy: String(row[10] || ''),
        doneDate: row[11] ? formatDateTime(row[11]) : '',
        eventId: String(row[12] || '').trim(),
      };
      if (task.status !== 'Done' && task.status !== 'Pending Approval') {
        activeTasksList.push(task);
        task.member.split(',').forEach((name) => {
          const n = name.trim();
          if (n) memberTaskCount[n] = (memberTaskCount[n] || 0) + 1;
        });
      }
      if (task.status === 'Done') tasks.done.push(task);
      else if (task.status === 'Pending Approval') tasks.pendingApproval.push(task);
      else tasks.todo.push(task);
    });

    const requesterIsAdmin = String(currentUser.accessLevel || '').toLowerCase().trim() === 'admin';
    const members = membersData
      .map((row) => {
        const name = String(row[1] || '');
        const team = String(row[2] || '');
        if (!name || !team) return null;
        const base = {
          id: String(row[0] || ''),
          name,
          team,
          role: String(row[3] || 'Member'),
          activeTasks: memberTaskCount[name] || 0,
          workload: Math.min(((memberTaskCount[name] || 0) / 5) * 100, 100),
          strikes: memberStrikesCount[name] || 0,
        };
        if (requesterIsAdmin) {
          base.email = String(row[5] || '').trim();
          base.accessLevel = String(row[6] || 'General').trim();
        }
        return base;
      })
      .filter(Boolean);

    const allTasks = [...tasks.todo, ...tasks.done, ...tasks.pendingApproval];
    const eventRequests = eventsData.map((row) => {
      const evId = String(row[0] || '');
      const teamName = String(row[2] || '');
      const rawCategory = String(row[10] || '').trim();
      const category = teamName.toLowerCase() === 'university'
        ? rawCategory || detectUniversityCategory(row[1])
        : rawCategory;
      const linked = allTasks.filter((t) => t.eventId && t.eventId === evId);
      const doneCnt = linked.filter((t) => t.status === 'Done').length;
      const pendCnt = linked.filter((t) => t.status === 'Pending Approval').length;
      return {
        id: evId,
        title: String(row[1] || ''),
        team: teamName,
        date: formatDateShort(row[3]),
        dateISO: toISODate(row[3]),
        status: String(row[4] || 'Pending'),
        time: normalizeTime(row[5]),
        location: String(row[6] || ''),
        description: String(row[7] || ''),
        endDate: row[8] ? toISODate(row[8]) : '',
        category,
        taskStats: {
          total: linked.length,
          done: doneCnt,
          remaining: Math.max(linked.length - doneCnt, 0),
          pendingApproval: pendCnt,
          percent: linked.length ? Math.round((doneCnt / linked.length) * 100) : 0,
        },
      };
    });

    const todayISO = toISODate(new Date());
    const announcements = announcementsData
      .filter((row) => {
        const expiry = row[5] ? toISODate(row[5]) : '';
        return !expiry || expiry >= todayISO;
      })
      .map((row) => ({
        id: String(row[0] || ''),
        title: String(row[1] || ''),
        content: String(row[2] || ''),
        author: String(row[3] || ''),
        date: formatDateTime(row[4]),
      }))
      .reverse();

    const todayStart = new Date(`${todayISO}T00:00:00Z`).getTime();
    const overdueTasks = allTasks.filter((t) => t.deadlineISO && new Date(`${t.deadlineISO}T00:00:00Z`).getTime() < todayStart && t.status !== 'Done');
    const dueSoon = allTasks.filter((t) => {
      if (!t.deadlineISO || t.status === 'Done') return false;
      const diff = (new Date(`${t.deadlineISO}T00:00:00Z`).getTime() - todayStart) / 86400000;
      return diff >= 0 && diff <= 1;
    });

    const teamStats = {};
    OFFICIAL_TEAMS.forEach((t) => { teamStats[t] = { team: t, total: 0, todoCount: 0, done: 0, overdue: 0 }; });
    allTasks.forEach((t) => {
      if (!teamStats[t.team]) teamStats[t.team] = { team: t.team, total: 0, todoCount: 0, done: 0, overdue: 0 };
      teamStats[t.team].total++;
      if (t.status === 'To Do') teamStats[t.team].todoCount++;
      if (t.status === 'Done') teamStats[t.team].done++;
      if (overdueTasks.some((o) => o.id === t.id)) teamStats[t.team].overdue++;
    });

    let semesters = [];
    let currentCounts = { tasks: 0, events: 0, universityEvents: 0, strikes: 0, announcements: 0 };
    const currentSemester = requesterIsAdmin ? await getCurrentSemesterName(settings) : '';
    if (requesterIsAdmin) {
      semesters = data[SHEETS.SEMESTERS]
        .map((row) => ({
          id: String(row[0] || ''),
          name: String(row[1] || ''),
          startDate: formatDateShort(row[2]),
          endDate: formatDateShort(row[3]),
          status: String(row[4] || 'Archived'),
          archivedAt: row[5] ? formatDateTime(row[5]) : '',
          archivedBy: String(row[6] || ''),
          tasksCount: Number(row[7]) || 0,
          eventsCount: Number(row[8]) || 0,
          strikesCount: Number(row[9]) || 0,
          announcementsCount: Number(row[10]) || 0,
        }))
        .filter((s) => s.name)
        .reverse();
      currentCounts = {
        tasks: tasksData.length,
        events: eventsData.length,
        universityEvents: eventsData.filter((r) => String(r[2] || '').trim().toLowerCase() === 'university').length,
        strikes: strikesData.length,
        announcements: announcementsData.length,
      };
    }

    return {
      success: true,
      data: {
        currentUser,
        currentSemester,
        semesters,
        currentCounts,
        tasks,
        activeTasksList,
        teams: OFFICIAL_TEAMS.map((t) => ({ name: t })),
        members,
        eventRequests,
        announcements,
        overdueTasks,
        dueSoon,
        teamStats: Object.values(teamStats),
        stats: {
          totalTasks: allTasks.length,
          activeTasks: activeTasksList.length,
          completedTasks: tasks.done.length,
          pendingApprovals: tasks.pendingApproval.length,
          activeTeams: OFFICIAL_TEAMS.length,
          members: members.length,
          pendingEvents: eventRequests.filter((e) => e.status === 'Pending').length,
          overdueTasks: overdueTasks.length,
          dueSoon: dueSoon.length,
        },
      },
    };
  },

  async requestNewEvent(data) {
    validateRequired(data.title, 'Event name');
    validateRequired(data.date, 'Event date');
    const teamName = sanitize(data.team || 'General');
    const isUniversity = teamName.toLowerCase() === 'university';
    const category = isUniversity ? sanitize(data.category) || detectUniversityCategory(data.title) : '';
    const cleanLocation = sanitize(data.location) || (isUniversity ? 'University' : '');
    const cleanTime = normalizeTime(data.time) || (isUniversity ? '09:00' : '10:00');
    const startDateISO = toISODate(data.date);
    const endDateISO = data.endDate ? toISODate(data.endDate) : '';
    if (!isUniversity) validateRequired(data.location, 'Location');

    const eventsRows = await readSheet(SHEETS.EVENTS);
    const conflict = await checkEventConflicts(eventsRows, startDateISO, cleanTime, cleanLocation, teamName, null, endDateISO);
    if (conflict) throw new Error(`Schedule Conflict: ${conflict}`);

    const id = nextId(eventsRows, 'EV-');
    const status = data.isAdmin ? 'Approved' : 'Pending';
    let calId = '';
    if (data.isAdmin) {
      calId = await createCalendarEvent({ ...data, team: teamName }, isUniversity, category, cleanLocation, cleanTime, startDateISO, endDateISO);
    }

    await appendRows(SHEETS.EVENTS, [[
      id, sanitize(data.title), teamName, startDateISO, status, cleanTime, cleanLocation, sanitize(data.description), endDateISO, calId, category,
    ]]);

    if (status === 'Pending') {
      const adminPhones = await getAdminPhones();
      await sendWhatsAppNotification(adminPhones, `⏳ *New Event Request Pending*\n\n*Event:* ${data.title}\n*Team:* ${isUniversity ? `University (${category})` : teamName}\n*Date:* ${startDateISO}`);
    } else if (status === 'Approved' && !isUniversity) {
      const teamPhones = await getPhonesForTeam(teamName);
      await sendWhatsAppNotification(teamPhones, `📅 *New Team Event Added*\n\n*Event:* ${data.title}\n*Date:* ${startDateISO}\n*Time:* ${cleanTime}\n*Location:* ${cleanLocation}`);
    } else if (status === 'Approved' && isUniversity && (category === 'Holiday' || category === 'Exam')) {
      const members = await readSheet(SHEETS.MEMBERS);
      const allPhones = members.map((r) => (r[4] ? String(r[4]).trim() : '')).filter(Boolean);
      const dateLabel = endDateISO && endDateISO !== startDateISO ? `${startDateISO} to ${endDateISO}` : startDateISO;
      await sendWhatsAppNotification(allPhones, `${category === 'Holiday' ? '🏖️' : '📝'} *University ${category} Added*\n\n*${sanitize(data.title)}*\n*Date:* ${dateLabel}`);
    }

    return { success: true, id };
  },

  async editEventRecord(data) {
    const eventsRows = await readSheet(SHEETS.EVENTS);
    const found = findRowIndex(eventsRows, data.id);
    if (!found) throw new Error('Event not found.');
    const cur = padRow(found.row, 11);

    const teamName = sanitize(data.team || 'General');
    const isUniversity = teamName.toLowerCase() === 'university';
    const category = isUniversity ? sanitize(data.category) || detectUniversityCategory(data.title) : '';
    const cleanLocation = sanitize(data.location) || (isUniversity ? 'University' : '');
    const cleanTime = normalizeTime(data.time) || (isUniversity ? '09:00' : '10:00');
    const startDateISO = toISODate(data.date);
    const endDateISO = data.endDate ? toISODate(data.endDate) : '';
    if (!isUniversity) validateRequired(data.location, 'Location');

    if (String(cur[4]) === 'Approved') {
      const conflict = await checkEventConflicts(eventsRows, startDateISO, cleanTime, cleanLocation, teamName, data.id, endDateISO);
      if (conflict) throw new Error(`Schedule Conflict: ${conflict}`);
    }

    await updateRange(`${qSheet(SHEETS.EVENTS)}!B${found.rowIndex}:K${found.rowIndex}`, [[
      sanitize(data.title), teamName, startDateISO, cur[4], cleanTime, cleanLocation, sanitize(data.description), endDateISO, cur[9], category,
    ]]);
    return { success: true };
  },

  async deleteEventRecord(eventId) {
    const eventsRows = await readSheet(SHEETS.EVENTS);
    const found = findRowIndex(eventsRows, eventId);
    if (found) {
      const calId = found.row[9];
      if (calId && SHARED_CALENDAR_ID) {
        try {
          await gFetch(`https://www.googleapis.com/calendar/v3/calendars/${encodeURIComponent(SHARED_CALENDAR_ID)}/events/${encodeURIComponent(calId)}`, { method: 'DELETE' });
        } catch {
          // Non-fatal
        }
      }
      await deleteRowByIndex(SHEETS.EVENTS, found.rowIndex);
    }
    return { success: true };
  },

  async approveEventRequest(eventId, newStatus = 'Approved') {
    const eventsRows = await readSheet(SHEETS.EVENTS);
    const found = findRowIndex(eventsRows, eventId);
    if (!found) throw new Error('Event not found.');
    const cur = padRow(found.row, 11);
    const targetStatus = newStatus || 'Approved';
    let calId = cur[9] || '';

    if (targetStatus === 'Approved' && !calId) {
      const isUni = String(cur[2] || '').toLowerCase() === 'university';
      calId = await createCalendarEvent(
        { title: cur[1], team: cur[2], description: cur[7] },
        isUni,
        cur[10] || detectUniversityCategory(cur[1]),
        cur[6],
        normalizeTime(cur[5]) || '10:00',
        toISODate(cur[3]),
        cur[8] ? toISODate(cur[8]) : ''
      );
    }

    await updateRange(`${qSheet(SHEETS.EVENTS)}!E${found.rowIndex}:E${found.rowIndex}`, [[targetStatus]]);
    if (calId && calId !== cur[9]) {
      await updateRange(`${qSheet(SHEETS.EVENTS)}!J${found.rowIndex}:J${found.rowIndex}`, [[calId]]);
    }

    if (targetStatus === 'Approved') {
      const teamPhones = await getPhonesForTeam(cur[2]);
      await sendWhatsAppNotification(teamPhones, `📅 *Team Event Approved*\n\n*Event:* ${cur[1]}\n*Date:* ${toISODate(cur[3])}\n*Time:* ${normalizeTime(cur[5])}\n*Location:* ${cur[6]}`);
    }
    return { success: true };
  },

  async addNewTask(data) {
    validateRequired(data.title, 'Task title');
    validateRequired(data.team, 'Team');
    validateRequired(data.members, 'Members');

    const tasksRows = await readSheet(SHEETS.TASKS);
    const id = nextId(tasksRows, 'T-');
    const cleanTitle = sanitize(data.title);
    const cleanTeam = sanitize(data.team);
    const cleanMembers = sanitize(data.members);
    const cleanPriority = data.priority || 'Medium';
    const cleanDeadline = data.deadline || '';
    const cleanNotes = sanitize(data.notes || '');
    const cleanEventId = sanitize(data.eventId || '');

    let linkedEventTitle = '';
    if (cleanEventId) {
      const evRows = await readSheet(SHEETS.EVENTS);
      const evFound = findRowIndex(evRows, cleanEventId);
      if (evFound) linkedEventTitle = String(evFound.row[1] || '').trim();
    }

    const actor = await getMemberByEmail(data.requesterEmail || '');
    const actorIsAdmin = Boolean(actor && actor.accessLevel.toLowerCase().trim() === 'admin');
    const actorIsHead = Boolean(actor && !actorIsAdmin && isTeamHeadRole(actor.role, actor.accessLevel));
    const isHeadOwnTeam = Boolean(actorIsHead && actor.team.toLowerCase().trim() === cleanTeam.toLowerCase().trim());

    const requiresApproval = actor ? !(actorIsAdmin || isHeadOwnTeam) : Boolean(data.requiresApproval);
    const status = requiresApproval ? 'Pending Approval' : 'To Do';
    const requestedByLabel = actor ? `${actor.name} (${actor.team})` : sanitize(data.requestedBy || 'Admin');

    await appendRows(SHEETS.TASKS, [[
      id, cleanTitle, cleanTeam, cleanMembers, status, cleanPriority, cleanDeadline, '', new Date().toISOString(), cleanNotes, requestedByLabel, '', cleanEventId,
    ]]);

    const eventLine = linkedEventTitle ? `\n*Event:* ${linkedEventTitle}` : '';
    if (status === 'To Do') {
      const phones = await getPhonesForMembers(cleanMembers);
      await sendWhatsAppNotification(phones, `📋 *New Task Assignment*\n\n*Task:* ${cleanTitle}${eventLine}\n*Team:* ${cleanTeam}\n*Priority:* ${cleanPriority}\n*Deadline:* ${cleanDeadline || 'No deadline'}\n*Notes:* ${cleanNotes || 'None'}\n\nAssigned by: ${requestedByLabel}`);
      if (isHeadOwnTeam) {
        const adminPhones = await getAdminPhones();
        await sendWhatsAppNotification(adminPhones, `ℹ️ *Team Task Assigned*\n\n*${actor.name}* (${actor.team}) assigned *${cleanTitle}*${eventLine} to *${cleanMembers}*.`);
      }
    } else {
      const adminPhones = await getAdminPhones();
      await sendWhatsAppNotification(adminPhones, `⏳ *New Task Pending Approval*\n\n*Task:* ${cleanTitle}${eventLine}\n*Target Team:* ${cleanTeam}\n*Assigned to:* ${cleanMembers}\n*Requested by:* ${requestedByLabel}`);
    }

    return { success: true, id, status, requiresApproval };
  },

  async updateTask(data) {
    const rows = await readSheet(SHEETS.TASKS);
    const found = findRowIndex(rows, data.id);
    if (!found) throw new Error('Task not found.');
    const cur = padRow(found.row, 13);
    const updatedNotes = data.notes !== undefined ? sanitize(data.notes) : cur[9];
    const updatedEventId = data.eventId !== undefined ? sanitize(data.eventId) : cur[12];
    await updateRange(`${qSheet(SHEETS.TASKS)}!B${found.rowIndex}:M${found.rowIndex}`, [[
      sanitize(data.title), sanitize(data.team), sanitize(data.members), cur[4] || 'To Do', data.priority, data.deadline, cur[7], cur[8], updatedNotes, cur[10], cur[11], updatedEventId,
    ]]);
    return { success: true };
  },

  async deleteTaskRecord(taskId) {
    const rows = await readSheet(SHEETS.TASKS);
    const found = findRowIndex(rows, taskId);
    if (found) await deleteRowByIndex(SHEETS.TASKS, found.rowIndex);
    return { success: true };
  },

  async changeTaskStatusWithFile(taskId, newStatus, fileLink) {
    const rows = await readSheet(SHEETS.TASKS);
    const found = findRowIndex(rows, taskId);
    if (!found) throw new Error('Task not found.');
    const cur = padRow(found.row, 13);
    const nextFile = fileLink || cur[7];
    const doneDate = newStatus === 'Done' ? new Date().toISOString() : '';

    await updateRange(`${qSheet(SHEETS.TASKS)}!E${found.rowIndex}:E${found.rowIndex}`, [[newStatus]]);
    if (nextFile !== cur[7]) {
      await updateRange(`${qSheet(SHEETS.TASKS)}!H${found.rowIndex}:H${found.rowIndex}`, [[nextFile]]);
    }
    await updateRange(`${qSheet(SHEETS.TASKS)}!L${found.rowIndex}:L${found.rowIndex}`, [[doneDate]]);

    if (newStatus === 'Done') {
      const phones = await getPhonesForMembers(cur[3]);
      await sendWhatsAppNotification(phones, `🎉 *Task Completed*\n\nYour task *"${cur[1]}"* is now marked *Done*.`);
    } else if (newStatus === 'To Do') {
      const phones = await getPhonesForMembers(cur[3]);
      await sendWhatsAppNotification(phones, `📋 *New Task Assignment*\n\n*Task:* ${cur[1]}\n*Team:* ${cur[2]}\n*Priority:* ${cur[5]}\n*Deadline:* ${toISODate(cur[6]) || 'No deadline'}`);
    }
    return { success: true };
  },

  async uploadTaskFile(_base64Data, filename, _mimeType, taskId) {
    // Service accounts do not have personal Google Drive storage quota by default.
    // Mark the task Done and record filename notice.
    await API_HANDLERS.changeTaskStatusWithFile(taskId, 'Done', '');
    return { success: true, note: `Task marked Done (${filename}). Attach Drive link manually if needed.` };
  },

  async issueStrike(memberName, reason, weightStr, authorName) {
    const rows = await readSheet(SHEETS.STRIKES);
    const id = nextId(rows, 'ST-');
    const weight = parseFloat(weightStr) || 0.5;
    await appendRows(SHEETS.STRIKES, [[id, sanitize(memberName), sanitize(reason), new Date().toISOString(), authorName || 'Admin', weight]]);

    const all = await readSheet(SHEETS.STRIKES);
    const target = String(memberName).trim().toLowerCase();
    const total = all.reduce((sum, r) => sum + (String(r[1] || '').trim().toLowerCase() === target ? (parseFloat(r[5]) || 1) : 0), 0);
    const phones = await getPhonesForMembers(memberName);
    await sendWhatsAppNotification(phones, `⚠️ *HR Violation Notice*\n\nDear ${memberName},\n*Details:* ${reason}\n*Penalty:* ${weight} Strike(s)\n*Total:* ${total} / 3.0`);
    return { success: true };
  },

  async addAnnouncement(title, content, expiryDate, authorName) {
    const rows = await readSheet(SHEETS.ANNOUNCEMENTS);
    const id = nextId(rows, 'ANN-');
    await appendRows(SHEETS.ANNOUNCEMENTS, [[id, sanitize(title), sanitize(content), authorName || 'Admin', new Date().toISOString(), expiryDate || '']]);
    const members = await readSheet(SHEETS.MEMBERS);
    const allPhones = members.map((r) => (r[4] ? String(r[4]).trim() : '')).filter(Boolean);
    await sendWhatsAppNotification(allPhones, `📢 *MMSS Official Announcement*\n\n*${title}*\n\n${content}\n\n_Posted by: ${authorName || 'Admin'}_`);
    return { success: true };
  },

  async deleteAnnouncement(id) {
    const rows = await readSheet(SHEETS.ANNOUNCEMENTS);
    const found = findRowIndex(rows, id);
    if (found) await deleteRowByIndex(SHEETS.ANNOUNCEMENTS, found.rowIndex);
    return { success: true };
  },

  async processOfflineQueue(queueData) {
    const results = [];
    for (const item of queueData || []) {
      try {
        if (item.action === 'changeTaskStatusWithFile') {
          await API_HANDLERS.changeTaskStatusWithFile(item.args[0], item.args[1], item.args[2]);
        } else if (item.action === 'approveEventRequest') {
          await API_HANDLERS.approveEventRequest(item.args[0], item.args[1] || 'Approved');
        }
        results.push({ id: item.qId, success: true });
      } catch (e) {
        results.push({ id: item.qId, success: false, error: e.message });
      }
    }
    return results;
  },

  async archiveAndResetSemester(options) {
    await ensureSheetsExist();
    const opts = options || {};
    const actor = await getMemberByEmail(opts.requesterEmail || '');
    if (!actor || actor.accessLevel.toLowerCase().trim() !== 'admin') {
      throw new Error('Unauthorized: Only Admins can archive or reset a semester.');
    }
    const oldSemesterName = sanitize(opts.oldSemesterName || (await getCurrentSemesterName()));
    const newSemesterName = sanitize(opts.newSemesterName || '');
    validateRequired(oldSemesterName, 'Current semester name to archive');
    validateRequired(newSemesterName, 'New semester name');

    const nowISO = new Date().toISOString();
    const archivedBy = actor.name || actor.email || 'Admin';
    const summary = { tasks: 0, events: 0, universityEvents: 0, strikes: 0, announcements: 0, keptUniversityEvents: 0 };

    if (opts.archiveTasks !== false) {
      const rows = await readSheet(SHEETS.TASKS);
      if (rows.length) {
        await appendRows(SHEETS.ARCHIVE_TASKS, rows.map((r) => [oldSemesterName, nowISO, archivedBy, ...padRow(r, 13)]));
        summary.tasks = rows.length;
      }
      await clearSheetKeepHeaders(SHEETS.TASKS);
    }

    if (opts.archiveEvents !== false) {
      const rows = await readSheet(SHEETS.EVENTS);
      if (rows.length) {
        summary.universityEvents = rows.filter((r) => String(r[2] || '').trim().toLowerCase() === 'university').length;
        await appendRows(SHEETS.ARCHIVE_EVENTS, rows.map((r) => [oldSemesterName, nowISO, archivedBy, ...padRow(r, 11)]));
        summary.events = rows.length;
      }
      await clearSheetKeepHeaders(SHEETS.EVENTS);
    }

    if (opts.resetStrikes !== false) {
      const rows = await readSheet(SHEETS.STRIKES);
      if (rows.length) {
        await appendRows(SHEETS.ARCHIVE_STRIKES, rows.map((r) => [oldSemesterName, nowISO, archivedBy, ...padRow(r, 6)]));
        summary.strikes = rows.length;
      }
      await clearSheetKeepHeaders(SHEETS.STRIKES);
    }

    if (opts.clearAnnouncements !== false) {
      const rows = await readSheet(SHEETS.ANNOUNCEMENTS);
      if (rows.length) {
        await appendRows(SHEETS.ARCHIVE_ANNOUNCEMENTS, rows.map((r) => [oldSemesterName, nowISO, archivedBy, ...padRow(r, 6)]));
        summary.announcements = rows.length;
      }
      await clearSheetKeepHeaders(SHEETS.ANNOUNCEMENTS);
    }

    const semRows = await readSheet(SHEETS.SEMESTERS);
    const semId = nextId(semRows, 'SEM-');
    await appendRows(SHEETS.SEMESTERS, [[
      semId, oldSemesterName, '', nowISO, 'Archived', nowISO, archivedBy, summary.tasks, summary.events, summary.strikes, summary.announcements,
    ]]);
    await setSetting('CURRENT_SEMESTER', newSemesterName);
    await setSetting('CURRENT_SEMESTER_START', toISODate(new Date()));

    if (opts.notifyMembers) {
      const members = await readSheet(SHEETS.MEMBERS);
      const allPhones = members.map((r) => (r[4] ? String(r[4]).trim() : '')).filter(Boolean);
      await sendWhatsAppNotification(allPhones, `🚀 *New Semester Started — ${newSemesterName}!*\n\nRecords from *${oldSemesterName}* have been archived and the dashboard is fresh for *${newSemesterName}*.`);
    }

    return { success: true, archivedSemester: oldSemesterName, newSemester: newSemesterName, summary };
  },

  async getArchivedSemesterData(semesterName, requesterEmail) {
    await ensureSheetsExist();
    const actor = await getMemberByEmail(requesterEmail || '');
    if (!actor || actor.accessLevel.toLowerCase().trim() !== 'admin') {
      throw new Error('Unauthorized: Only Admins can view archived semesters.');
    }
    const target = sanitize(semesterName);
    if (!target) throw new Error('Semester name is required.');

    const data = await batchReadSheets([
      SHEETS.ARCHIVE_TASKS,
      SHEETS.ARCHIVE_EVENTS,
      SHEETS.ARCHIVE_STRIKES,
      SHEETS.ARCHIVE_ANNOUNCEMENTS,
      SHEETS.MEMBERS,
    ]);
    const match = (row) => String(row[0] || '').trim() === target;

    const tasks = data[SHEETS.ARCHIVE_TASKS].filter(match).map((r) => ({
      id: String(r[3] || ''),
      title: String(r[4] || ''),
      team: String(r[5] || ''),
      member: String(r[6] || ''),
      status: normalizeTaskStatus(r[7]),
      priority: String(r[8] || 'Medium'),
      deadline: formatDateShort(r[9]),
      fileLink: String(r[10] || ''),
      notes: String(r[12] || ''),
      requestedBy: String(r[13] || ''),
      doneDate: r[14] ? formatDateTime(r[14]) : '',
      eventId: String(r[15] || '').trim(),
    }));

    const events = data[SHEETS.ARCHIVE_EVENTS].filter(match).map((r) => ({
      id: String(r[3] || ''),
      title: String(r[4] || ''),
      team: String(r[5] || ''),
      date: formatDateShort(r[6]),
      status: String(r[7] || ''),
      time: String(r[8] || ''),
      location: String(r[9] || ''),
      description: String(r[10] || ''),
      endDate: r[11] ? toISODate(r[11]) : '',
    }));

    const strikes = data[SHEETS.ARCHIVE_STRIKES].filter(match).map((r) => ({
      id: String(r[3] || ''),
      memberName: String(r[4] || '').trim(),
      reason: String(r[5] || ''),
      date: formatDateShort(r[6]),
      addedBy: String(r[7] || ''),
      weight: parseFloat(r[8]) || 1,
    }));

    const announcements = data[SHEETS.ARCHIVE_ANNOUNCEMENTS].filter(match).map((r) => ({
      id: String(r[3] || ''),
      title: String(r[4] || ''),
      content: String(r[5] || ''),
      author: String(r[6] || ''),
      date: formatDateTime(r[7]),
    }));

    const strikeTotals = {};
    strikes.forEach((st) => {
      strikeTotals[st.memberName] = (strikeTotals[st.memberName] || 0) + st.weight;
    });
    const certificateSummary = data[SHEETS.MEMBERS]
      .map((r) => {
        const name = String(r[1] || '').trim();
        const team = String(r[2] || '').trim();
        if (!name || !team) return null;
        const totalStrikes = Number((strikeTotals[name] || 0).toFixed(2));
        return { name, team, role: String(r[3] || 'Member').trim(), strikes: totalStrikes, eligible: totalStrikes < 3 };
      })
      .filter(Boolean)
      .sort((a, b) => b.strikes - a.strikes);

    return {
      success: true,
      data: { semesterName: target, tasks, events, strikes, announcements, certificateSummary },
    };
  },

  async updateMemberRoleAndTeam(data) {
    const actor = await getMemberByEmail(data?.requesterEmail || '');
    if (!actor || actor.accessLevel.toLowerCase().trim() !== 'admin') {
      throw new Error('Unauthorized: Only Admins can update member roles or teams.');
    }
    validateRequired(data.id, 'Member ID');
    validateRequired(data.team, 'Team');
    validateRequired(data.role, 'Role');
    validateRequired(data.accessLevel, 'Access level');

    const rows = await readSheet(SHEETS.MEMBERS);
    const found = findRowIndex(rows, data.id);
    if (!found) throw new Error('Member not found.');
    await updateRange(`${qSheet(SHEETS.MEMBERS)}!C${found.rowIndex}:D${found.rowIndex}`, [[sanitize(data.team), sanitize(data.role)]]);
    await updateRange(`${qSheet(SHEETS.MEMBERS)}!G${found.rowIndex}:G${found.rowIndex}`, [[sanitize(data.accessLevel)]]);
    return { success: true };
  },
};

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method === 'OPTIONS') {
    res.status(204).end();
    return;
  }

  if (req.method === 'GET') {
    let hasServiceAccount = false;
    let serviceEmail = '';
    try {
      const creds = getServiceAccountCreds();
      hasServiceAccount = true;
      serviceEmail = creds.clientEmail;
    } catch {
      hasServiceAccount = false;
    }
    res.status(200).json({
      ok: true,
      service: 'MMSS APP Vercel API',
      hasServiceAccount,
      serviceEmail: serviceEmail ? `${serviceEmail.slice(0, 6)}...${serviceEmail.slice(serviceEmail.indexOf('@'))}` : '',
      spreadsheetId: SPREADSHEET_ID,
    });
    return;
  }

  if (req.method !== 'POST') {
    res.status(405).json({ success: false, message: 'Method not allowed' });
    return;
  }

  try {
    const rawBody = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
    const action = String(rawBody.action || '').trim();
    const args = Array.isArray(rawBody.args) ? rawBody.args : [];
    const fn = API_HANDLERS[action];
    if (!fn) {
      res.status(400).json({ success: false, message: `Unknown API action: ${action}` });
      return;
    }
    const result = await fn(...args);
    res.status(200).json(result !== undefined ? result : { success: true });
  } catch (err) {
    console.error('MMSS Vercel API error:', err);
    res.status(500).json({ success: false, message: err?.message || String(err) });
  }
}
