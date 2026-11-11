#!/usr/bin/env python3
"""交互查询/核销个人 GLM 重置卡。Python 3.10+，仅标准库。

社区未公开接口参考：https://github.com/yetone/magpie/issues/2716
不领取新卡，不读取本项目配置，不保存 Key，不自动重试使用请求。
"""
import argparse
from datetime import datetime, timedelta, timezone
import getpass
import json
import os
import sys
import urllib.error
import urllib.request
import uuid

TZ = timezone(timedelta(hours=8))
ROOTS = {"bigmodel": "https://bigmodel.cn", "zai": "https://api.z.ai"}
PATH = "/api/biz/customer-package-reset/"


class ApiError(Exception):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ApiError("接口发生重定向，已停止，未向其他地址转发 Key。")


class Client:
    def __init__(self, site, key):
        self.root = ROOTS[site]
        self.key = key
        self.opener = urllib.request.build_opener(NoRedirect())

    def call(self, action, body=None):
        raw = None if body is None else json.dumps(body).encode("utf-8")
        req = urllib.request.Request(self.root + PATH + action, data=raw, headers={
            "Authorization": self.key, "Accept": "application/json",
            "Content-Type": "application/json", "User-Agent": "glm-reset-cards/1.0",
        })
        try:
            with self.opener.open(req, timeout=30) as response:
                payload = response.read(1024 * 1024)
        except urllib.error.HTTPError as exc:
            raise ApiError(f"HTTP {exc.code}：请检查 Key、平台和套餐权限。") from None
        except (urllib.error.URLError, TimeoutError, OSError):
            raise ApiError("网络异常。若正在使用卡片，结果可能未知；请重新查询，勿直接重复使用。") from None
        try:
            env = json.loads(payload)
        except (ValueError, UnicodeError):
            raise ApiError("服务器未返回有效 JSON；若正在使用卡片，请重新查询确认结果。") from None
        if not isinstance(env, dict) or "code" not in env:
            raise ApiError("返回格式未知；若正在使用卡片，请重新查询确认结果。")
        if str(env["code"]) not in ("0", "200") or env.get("success") is False:
            # 不输出服务器原文，避免异常响应回显凭据。
            raise ApiError("接口拒绝请求：请检查权限、卡片状态和接口是否发生变化。")
        return env.get("data")

    def cards(self):
        return parse_cards(self.call("list?targetType=PERSONAL"))

    def use(self, card):
        if not usable(card):
            raise ApiError("卡片不可用、已过期，或缺少有效 ID/有效期，拒绝核销。")
        return self.call("use", {
            "targetType": "PERSONAL", "resetType": card["resetType"],
            "recordId": card["recordId"], "grantType": card.get("grantType", ""),
            "requestId": str(uuid.uuid4()),
        })


def expiry(value):
    try:
        if isinstance(value, bool):
            return None
        if isinstance(value, (int, float)) or (isinstance(value, str) and value.isdigit()):
            number = float(value)
            return datetime.fromtimestamp(number / 1000 if number > 1e12 else number, TZ)
        result = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return result.replace(tzinfo=TZ) if result.tzinfo is None else result.astimezone(TZ)
    except (ValueError, TypeError, OverflowError, OSError):
        return None


def parse_cards(data):
    if not isinstance(data, dict) or not any(k in data for k in ("fiveHourResets", "weekResets")):
        raise ApiError("卡片列表格式未知，已停止。")
    result = []
    for field, kind in (("fiveHourResets", "FIVE_HOUR"), ("weekResets", "WEEK")):
        rows = data.get(field, [])
        if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
            raise ApiError("卡片列表格式未知，已停止。")
        for row in rows:
            result.append({**row, "resetType": kind})
    return result


def usable(card):
    record = card.get("recordId")
    valid_id = ((isinstance(record, int) and not isinstance(record, bool) and record > 0)
                or (isinstance(record, str) and record.strip() not in ("", "0")))
    end = expiry(card.get("expireTime"))
    return (card.get("available") is True and valid_id and end is not None
            and end > datetime.now(TZ) and card.get("resetType") in ("FIVE_HOUR", "WEEK"))


def show(cards):
    print("\n有效期均为北京时间 UTC+8：")
    if not cards:
        print("没有重置卡。")
    for number, card in enumerate(cards, 1):
        end = expiry(card.get("expireTime"))
        label = "5 小时" if card["resetType"] == "FIVE_HOUR" else "每周"
        status = "可使用" if usable(card) else "不可使用（已用/过期/字段缺失）"
        when = end.strftime("%Y-%m-%d %H:%M:%S") if end else "未知"
        print(f"{number}. {label}卡 | 到期 {when} | {status}")


def interact(client, list_only=False):
    cards = client.cards()
    show(cards)
    if list_only or not any(usable(c) for c in cards):
        return
    while True:
        choice = input("\n输入卡片序号，或 q 退出：").strip()
        if choice.lower() in ("q", "quit", ""):
            return
        if not choice.isdigit() or not 1 <= int(choice) <= len(cards):
            print("请输入列表中的序号。")
            continue
        selected = cards[int(choice) - 1]
        if not usable(selected):
            print("该卡片不可使用。")
            continue
        # 再查询同一张卡，避免展示后已被其他客户端使用或状态改变。
        fresh = client.cards()
        matches = [c for c in fresh if c.get("recordId") == selected.get("recordId")
                   and c["resetType"] == selected["resetType"]]
        if len(matches) != 1 or not usable(matches[0]) or matches[0] != selected:
            print("卡片状态已变化，请重新运行查询。")
            return
        print("\n即将消耗以下一张卡片：")
        show([selected])
        if input("输入 USE 确认使用，其他输入取消：").strip() != "USE":
            print("已取消，未发送使用请求。")
            return
        client.use(selected)
        print("服务器已确认使用成功。")
        try:
            show(client.cards())
        except ApiError as exc:
            print(f"使用已成功，但刷新列表失败：{exc}")
        return


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--site", choices=ROOTS, default="bigmodel", help="默认国内 bigmodel；国际站选 zai")
    parser.add_argument("--key-env", help="从指定环境变量读取 Key；默认隐藏输入")
    parser.add_argument("--list-only", action="store_true", help="只查询，不提供使用入口")
    args = parser.parse_args()
    try:
        if args.key_env:
            key = os.environ.get(args.key_env, "").strip()
        else:
            if not sys.stdin.isatty():
                raise ApiError("隐藏输入需要交互终端；也可使用 --key-env 指定环境变量。")
            key = getpass.getpass("API Key（隐藏输入，不保存）：").strip()
        if not key or any(c.isspace() for c in key):
            raise ApiError("Key 为空或包含空白字符。")
        print(f"平台：{args.site} | 仅查询/使用个人套餐已有卡片")
        interact(Client(args.site, key), args.list_only)
        return 0
    except (EOFError, KeyboardInterrupt):
        print("\n已退出；若使用请求已经发出，请重新查询确认结果。")
        return 130
    except ApiError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
