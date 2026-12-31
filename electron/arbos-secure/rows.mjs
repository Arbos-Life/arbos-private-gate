// What the encrypted-chat page (chat.js) is given, by whoever shows it: the desktop app or secure-web/.

/** The member string the library gives this account's own rows (`user:<localpart>`). */
export function memberOf(userId) {
  return `user:${String(userId).replace(/^@/, "").split(":")[0]}`;
}

/** A row as the window draws it: what is on screen, and nothing else of the event. */
export function rowView(row, me) {
  return {
    id: String(row?.id ?? ""), sender: String(row?.sender_name ?? ""), text: String(row?.text ?? ""), at: Number(row?.created_at) || 0,
    mine: row?.sender === me, pending: row?.pending === true, locked: row?.locked === true, restored: row?.restored === true,
  };
}

const MAX_TEXT = 32 * 1024;
/** One room of `helper`, as its page is served it. Security: a page never names a room, and gets the rows as `rowView` has them. */
export function roomOf(helper, room_id) {
  const me = memberOf(helper.userId), rows = (list) => (Array.isArray(list) ? list.map((row) => rowView(row, me)) : null);
  return {
    rows: async () => rows(await helper.call("open_room", { room_id })),
    older: async () => rows(await helper.call("load_older", { room_id })),
    async send(text, id) {
      if (typeof text !== "string" || !text.trim() || new TextEncoder().encode(text).length > MAX_TEXT || typeof id !== "string" || !/^[A-F0-9]{32}$/.test(id)) throw new Error("not a message");
      await helper.call("send_text", { room_id, text, local_id: id });
      return true;
    },
    listen: (heard) => helper.onEvent((event) => { if (event.event === "timeline" && event.room_id === room_id) heard(rows(event.rows)); }),
  };
}
