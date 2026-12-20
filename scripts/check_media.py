#!/usr/bin/env python3
"""One half of a two-client test. Requires livekit 1.3.0 and a disposable Squad server."""
import argparse
import asyncio
import http.client
import json
import math
import sys
from array import array

from livekit import rtc


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def selected(stats):
    transports = [row.transport.transport.selected_candidate_pair_id for row in stats
                  if row.HasField("transport") and row.transport.transport.selected_candidate_pair_id]
    pairs = {row.candidate_pair.rtc.id: row.candidate_pair.candidate_pair for row in stats
             if row.HasField("candidate_pair")}
    remote = {row.remote_candidate.rtc.id: row.remote_candidate.candidate for row in stats
              if row.HasField("remote_candidate")}
    require(transports, "no selected ICE pair")
    result = []
    for pair_id in transports:
        pair = pairs[pair_id]
        require(pair.bytes_received and pair.bytes_sent, "idle ICE pair")
        candidate = remote[pair.remote_candidate_id]
        result.append((candidate.protocol.lower(), candidate.port))
    return result


async def run(args):
    token = None

    def api(path, data=None):
        conn = http.client.HTTPSConnection(args.primary, timeout=8)
        try:
            headers = {"Content-Type": "application/json"}
            if token:
                headers["Authorization"] = "Bearer " + token
            conn.request("POST" if data is not None else "GET", "/api/" + path,
                         json.dumps(data) if data is not None else None, headers)
            response = conn.getresponse()
            require(200 <= response.status < 300, f"{path.split('/')[0]} HTTP {response.status}")
            return json.loads(response.read())
        finally:
            conn.close()

    password = sys.stdin.readline().strip()
    require(len(password) >= 16, "supply the test account password on stdin")
    login = api("auth/register" if args.register else "auth/login", {"username": args.user, "password": password})
    token = login["token"]
    uid = login["user"]["id"]
    guild = next(g for g in api("guilds") if g.get("is_primary"))
    base = "guilds/" + guild["id"]
    channel = [c for c in api(base + "/channels") if c["kind"] == "voice"][args.channel_index]
    cid = channel["id"]
    body = {"media_registry": 1} if args.registry else {}
    if args.select_backend:
        body.update(media_registry=1, backend_id=args.select_backend)
    voice = api(f"channels/{cid}/voice-token", body)
    if args.check_video:
        require(voice.get("screen_transport") == "livekit" and not voice.get("audio_only"), "expected room media")
    if args.expect_backend:
        require(voice.get("backend_id") == args.expect_backend, "wrong backend assignment")
    require(voice["url"] == "wss://" + args.media, "unexpected media destination")
    require(voice["can_speak"], "test user may not publish")
    print("PASS API voice token and WSS route", args.media, flush=True)

    def roster():
        return {p["user_id"] for p in api(base + "/voice") if p["channel_id"] == cid}

    room = rtc.Room()
    source = rtc.AudioSource(48000, 1)
    heard = asyncio.Event()
    streams = []

    async def receive(track):
        stream = rtc.AudioStream(track)
        try:
            count = 0
            async for event in stream:
                if max(event.frame.data) > 200:
                    count += 1
                if count >= 50:
                    heard.set()
                    break
        finally:
            await stream.aclose()

    @room.on("track_subscribed")
    def subscribed(track, pub, peer):
        if track.kind == rtc.TrackKind.KIND_AUDIO and peer.identity != uid:
            streams.append(asyncio.create_task(receive(track)))

    await room.connect(voice["url"], voice["token"])
    try:
        options = rtc.TrackPublishOptions(source=rtc.TrackSource.SOURCE_MICROPHONE)
        await room.local_participant.publish_track(rtc.LocalAudioTrack.create_audio_track("probe", source), options)
        tone = array("h", (int(5000 * math.sin(2 * math.pi * 500 * i / 48000)) for i in range(480))).tobytes()
        for i in range(4500):
            await source.capture_frame(rtc.AudioFrame(tone, 48000, 1, 480))
            if i % 100 == 0 and heard.is_set() and uid in roster():
                break
        require(heard.is_set(), "no decoded audio from peer")
        require(uid in roster(), "participant_joined webhook missing")
        print("PASS 50 non-silent frames and webhook-based presence")
        for _ in range(250):
            await source.capture_frame(rtc.AudioFrame(tone, 48000, 1, 480))
        stats = await room.get_rtc_stats()
        # LiveKit may negotiate one bundled peer connection for both directions.
        paths = []
        for rows in (stats.publisher_stats, stats.subscriber_stats):
            if rows:
                paths.extend(selected(rows))
        require(paths and all(proto == args.transport for proto, _ in paths), "wrong ICE transport")
        print("transport", paths)
        if args.check_video:
            for kind in (rtc.TrackSource.SOURCE_CAMERA, rtc.TrackSource.SOURCE_SCREENSHARE):
                video = rtc.VideoSource(64, 64)
                track = rtc.LocalVideoTrack.create_video_track("probe", video)
                try:
                    await asyncio.wait_for(room.local_participant.publish_track(
                        track, rtc.TrackPublishOptions(source=kind)), 18)
                    print("PASS published video source", kind, flush=True)
                finally:
                    await video.aclose()
        if args.wait_for_kick:
            for _ in range(60):
                if not room.isconnected():
                    print("PASS remote disconnect")
                    break
                await asyncio.sleep(0.5)
            else:
                raise RuntimeError("expected moderator disconnect")
    finally:
        await room.disconnect()
        for task in streams:
            task.cancel()
        await asyncio.gather(*streams, return_exceptions=True)
        await source.aclose()
    for _ in range(20):
        if uid not in roster():
            print("PASS voice state cleared after disconnect")
            return
        await asyncio.sleep(0.5)
    raise RuntimeError("participant_left webhook missing")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--primary", required=True)
    parser.add_argument("--media", required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--transport", choices=["udp", "tcp"], required=True)
    parser.add_argument("--register", action="store_true")
    parser.add_argument("--channel-index", type=int, default=0)
    parser.add_argument("--registry", action="store_true")
    parser.add_argument("--wait-for-kick", action="store_true", help="require a moderator to disconnect this client")
    parser.add_argument("--expect-backend")
    parser.add_argument("--select-backend")
    parser.add_argument("--check-video", action="store_true")
    asyncio.run(asyncio.wait_for(run(parser.parse_args()), 85))
