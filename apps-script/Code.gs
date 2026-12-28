/**
 * angel_inlace — Google Sheet writer (Google Apps Script)
 *
 * SETUP (5 minutes)
 * 1. Open your Google Sheet, then Extensions -> Apps Script.
 * 2. Delete the sample code and paste this whole file. Save.
 * 3. In Project Settings -> Script properties, add:
 *       SHEETS_SECRET = (a long random password you make up)
 * 4. Run the function setupSheet once (choose the sheet when asked). It adds the header row.
 * 5. Share the Sheet: Share -> General access -> Anyone with the link -> Viewer.
 * 6. Deploy -> New deployment -> Web app
 *       Execute as: Me
 *       Who has access: Anyone
 *    Copy the Web app URL.
 * 7. Put these in server/.env:
 *       GOOGLE_SHEET_ID=the id from the sheet URL
 *       GOOGLE_SHEETS_WEBAPP_URL=the web app URL
 *       GOOGLE_SHEETS_SECRET=the same secret as step 3
 * 8. Restart the server.
 */

const HEADERS = ["id", "name", "category", "size", "details", "price", "status", "ownPrice", "photo", "back", "createdAt", "arrival"];

function setupSheet() {
  const sh = SpreadsheetApp.getActiveSpreadsheet().getSheets()[0];
  if (sh.getLastRow() === 0) sh.appendRow(HEADERS);
  sh.getRange(1, 1, 1, HEADERS.length).setFontWeight("bold");
  sh.setFrozenRows(1);
  // Give ids to rows that do not have one yet (first cell is the item name, not an id)
  const last = sh.getLastRow();
  if (last > 1) {
    const values = sh.getRange(2, 1, last - 1, 2).getValues();
    for (let i = 0; i < values.length; i++) {
      if (values[i][0] && values[i][1] && String(values[i][0]).length > 0 && !/^(seed-|it_|row-)/.test(String(values[i][0]))) {
        // looks like an old sheet without an id column
      }
    }
  }
}

function doPost(e) {
  const out = (obj) => ContentService.createTextOutput(JSON.stringify(obj)).setMimeType(ContentService.MimeType.JSON);
  try {
    const body = JSON.parse((e && e.postData && e.postData.contents) || "{}");
    const secret = PropertiesService.getScriptProperties().getProperty("SHEETS_SECRET") || "";
    if (!secret || !safeStr(String(body.secret || ""), secret)) return out({ ok: false, error: "Bad secret" });
    const sh = SpreadsheetApp.getActiveSpreadsheet().getSheets()[0];
    ensureHeaders(sh);
    if (body.action === "ping") return out({ ok: true });
    const item = body.item || {};

    if (body.action === "upsert") {
      let row = findRow(sh, item.id, body.row);
      const values = [
        String(item.id || ""),
        String(item.name || ""),
        String(item.category || ""),
        String(item.size || ""),
        String(item.details || ""),
        String(item.price || ""),
        String(item.status || "available"),
        String(item.ownPrice ? "1" : ""),
        String(item.photo || ""),
        String(item.back || ""),
        String(item.createdAt || Date.now()),
        String(item.arrival || "")
      ];
      if (row) {
        sh.getRange(row, 1, 1, HEADERS.length).setValues([values]);
      } else {
        sh.appendRow(values);
        row = sh.getLastRow();
      }
      return out({ ok: true, row: row });
    }

    if (body.action === "delete") {
      const row = findRow(sh, body.id, body.row);
      if (row && row > 1) sh.deleteRow(row);
      return out({ ok: true });
    }

    if (body.action === "upload") {
      const m = /^data:image\/(jpeg|png|webp);base64,([A-Za-z0-9+/=]+)$/.exec(String(body.dataUrl || ""));
      if (!m) return out({ ok: false, error: "Bad image data" });
      const bytes = Utilities.base64Decode(m[2]);
      if (bytes.length > 3 * 1024 * 1024) return out({ ok: false, error: "Photo is too large" });
      const folder = getUploadFolder();
      const ext = m[1] === "jpeg" ? "jpg" : m[1];
      const stamp = Utilities.formatDate(new Date(), "GMT+8", "yyyyMMdd-HHmmss");
      const name = "angel_inlace-" + stamp + "-" + Math.floor(Math.random() * 1000000) + "." + ext;
      const file = folder.createFile(Utilities.newBlob(bytes, "image/" + m[1], name));
      try { file.setSharing(DriveApp.Access.ANYONE_WITH_LINK, DriveApp.Permission.VIEW); } catch (err) {}
      return out({ ok: true, id: file.getId(), url: "https://drive.google.com/thumbnail?id=" + file.getId() + "&sz=w1000" });
    }

    return out({ ok: false, error: "Unknown action" });
  } catch (err) {
    return out({ ok: false, error: String(err && err.message || err) });
  }
}

function getUploadFolder() {
  const it = DriveApp.getFoldersByName("angel_inlace uploads");
  return it.hasNext() ? it.next() : DriveApp.createFolder("angel_inlace uploads");
}

function safeStr(a, b) {
  const x = String(a == null ? "" : a), y = String(b == null ? "" : b);
  let d = x.length ^ y.length;
  const n = Math.max(x.length, y.length);
  for (let i = 0; i < n; i++) d |= (x.charCodeAt(i) || 0) ^ (y.charCodeAt(i) || 0);
  return d === 0;
}

function ensureHeaders(sh) {
  const lastCol = Math.max(sh.getLastColumn(), 1);
  const row1 = sh.getRange(1, 1, 1, lastCol).getValues()[0].map(function (v) { return String(v).trim().toLowerCase(); });
  if (row1.join("") === "") {
    sh.getRange(1, 1, 1, HEADERS.length).setValues([HEADERS]);
    sh.setFrozenRows(1);
    return;
  }
  // make sure column A is the id column; if the old sheet starts with "name", fix it once
  if (row1[0] === "name") {
    sh.insertColumnBefore(1);
    sh.getRange(1, 1).setValue("id");
  }
  while (sh.getLastColumn() < HEADERS.length) sh.insertColumnsAfter(sh.getLastColumn(), 1);
  const nowRow = sh.getRange(1, 1, 1, HEADERS.length).getValues()[0];
  for (let i = 0; i < HEADERS.length; i++) {
    if (!String(nowRow[i] || "").trim()) sh.getRange(1, i + 1).setValue(HEADERS[i]);
  }
  sh.setFrozenRows(1);
}

function findRow(sh, id, rowHint) {
  const last = sh.getLastRow();
  if (rowHint && Number(rowHint) >= 2 && Number(rowHint) <= last) return Number(rowHint);
  if (!id) return 0;
  if (last < 2) return 0;
  const ids = sh.getRange(2, 1, last - 1, 1).getValues();
  for (let i = 0; i < ids.length; i++) {
    if (String(ids[i][0] || "") === String(id)) return i + 2;
  }
  return 0;
}
