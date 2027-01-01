"""Handle verified private Bot API updates for Android consent. No HTTP entry point."""
import re


def telegram_button(update, bot_id, send, call):
    """Use only from the authenticated Telegram update loop, before generic /start."""
    if type(bot_id) is not int or bot_id <= 0 or not isinstance(update, dict):
        return False
    query = update.get("callback_query")
    if query is not None:
        if not isinstance(query, dict):
            return False
        data = query.get("data")
        if not isinstance(data, str) or not data.startswith("av2."):
            return False
        if not isinstance(query.get("id"), str) or not query["id"] or "inline_message_id" in query:
            return True
        msg, user = query.get("message"), query.get("from")
        if not isinstance(msg, dict):
            return True
    else:
        msg = update.get("message")
        if not isinstance(msg, dict) or "successful_payment" in msg:
            return False
        text = msg.get("text")
        if not isinstance(text, str) or not text.startswith("/start av2_"):
            return False
        user = msg.get("from")
    chat = msg.get("chat")
    if not isinstance(user, dict) or not isinstance(chat, dict):
        return True
    uid = user.get("id")
    if (type(uid) is not int or not 0 < uid < 2**63 or user.get("is_bot") is not False
            or type(chat.get("id")) is not int or chat["id"] != uid
            or chat.get("type") != "private" or (query is None and "edit_date" in msg)
            or any(k in msg for k in (
                "forward_origin", "forward_date", "via_bot", "sender_chat",
                "business_connection_id"))):
        return True

    def request(action, value):
        try:
            reply = call({"kind": "android_approval", "uid": uid, "action": action, "value": value})
            if isinstance(reply, dict) and isinstance(reply.get("status"), str):
                return reply
        except Exception:
            pass
        return {"status": "unavailable"}

    def notify(method, **kw):
        try:
            send(method, **kw)
        except Exception:
            # The owner can reopen the same request. Never log update content.
            return

    status_text = {
        "inactive": "Доступ не активен. Откройте кабинет и проверьте подписку.",
        "done": "Вход уже подтверждён. Вернитесь в приложение ARGOS VPN.",
        "approved": "Вход подтверждён. Вернитесь в ARGOS VPN — профили загрузятся автоматически.",
        "cancelled": "Вход отменён. Профили не выданы.",
        "expired": "Эта кнопка устарела. Используйте последнее сообщение или начните вход заново в ARGOS VPN.",
        "unavailable": "Сервис входа временно недоступен. Повторите попытку из ARGOS VPN."
    }
    if query is None:
        value = text[len("/start av2_"):]
        if not re.fullmatch(r"[A-Za-z0-9_-]{32}", value):
            return True
        result = request("open", value)
        status = result["status"]
        nonce, label = result.get("nonce"), result.get("label")
        if (status == "prompt" and isinstance(nonce, str) and isinstance(label, str)
                and re.fullmatch(r"[A-Za-z0-9_-]{32}", nonce) and re.fullmatch("[0-9]{6}", label)):
            number = label[:3] + " " + label[3:]
            panel = {"inline_keyboard": [
                [{"text": "Подтвердить вход · " + number, "callback_data": "av2.y." + nonce}],
                [{"text": "Отклонить", "callback_data": "av2.n." + nonce}]]}
            notify("sendMessage", chat_id=uid, protect_content=True,
                   text="Вход в ARGOS VPN · " + number +
                        "\n\nПодтверждайте, только если сами начали вход и номер совпадает с номером в приложении на этом телефоне. Иначе нажмите «Отклонить».",
                   reply_markup=panel)
        else:
            notify("sendMessage", chat_id=uid, text=status_text.get(status, status_text["unavailable"]))
        return True

    sender = msg.get("from")
    message_id = msg.get("message_id")
    markup = msg.get("reply_markup")
    rows = markup.get("inline_keyboard") if isinstance(markup, dict) else None
    match = re.fullmatch(r"av2\.([yn])\.([A-Za-z0-9_-]{32})", data)
    valid = (match and type(message_id) is int and message_id > 0
             and isinstance(sender, dict) and sender.get("is_bot") is True
             and type(sender.get("id")) is int and sender["id"] == bot_id
             and isinstance(rows, list) and any(
                 isinstance(b, dict) and b.get("callback_data") == data
                 for row in rows if isinstance(row, list) for b in row))
    if not valid:
        notify("answerCallbackQuery", callback_query_id=query["id"], text=status_text["expired"])
        return True
    result = request("approve" if match[1] == "y" else "cancel", match[2])
    status = result["status"]
    answer = status_text.get(status, status_text["unavailable"])
    notify("answerCallbackQuery", callback_query_id=query["id"], text=answer)
    if status in ("approved", "cancelled", "inactive"):
        notify("editMessageText", chat_id=uid, message_id=message_id, text=answer,
               reply_markup={"inline_keyboard": []})
    return True
