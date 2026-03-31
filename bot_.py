"""
╔══════════════════════════════════════════════════════════════════════╗
║              Discord Security Bot - Reaps AntiSpam                   ║
║   Anti-Raid | Anti-Spam | Anti-Links | Tickets | Logs | Mod         ║
║                                                                      ║
║   ⚠️  NEVER share your token. Use .env file for secrets.            ║
║                                                                      ║
║   SETUP:                                                             ║
║   1. Add DISCORD_TOKEN=your_token to a .env file                    ║
║   2. Add GUILD_ID=your_server_id to .env for instant command sync   ║
║   3. Enable all Privileged Intents in Discord Developer Portal      ║
╚══════════════════════════════════════════════════════════════════════╝
"""

import discord
from discord.ext import commands, tasks
from discord import app_commands
import aiosqlite
import asyncio
import re
import time
import json
import os
import logging
from datetime import datetime, timedelta, timezone
from collections import defaultdict, deque
from typing import Optional
from dotenv import load_dotenv

# ─────────────────────────── LOAD ENV ─────────────────────────────────
load_dotenv()
TOKEN = os.getenv("DISCORD_TOKEN")
if not TOKEN:
    raise ValueError("❌ DISCORD_TOKEN not found in .env file!")

# GUILD_ID enables instant slash command sync for your server.
# Add GUILD_ID=123456789 to your .env file (right-click server → Copy Server ID).
# Leave blank to use global sync (takes up to 1 hour to propagate).
_raw_guild_id = os.getenv("GUILD_ID", "").strip()
GUILD_ID = int(_raw_guild_id) if _raw_guild_id.isdigit() else None

DB_PATH = os.getenv("DB_PATH", "bot_data.db")
LOG_LEVEL = getattr(logging, os.getenv("LOG_LEVEL", "INFO"))

# ─────────────────────────── LOGGING ──────────────────────────────────
logging.basicConfig(
    level=LOG_LEVEL,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler("bot.log", encoding="utf-8")
    ]
)
log = logging.getLogger("SecurityBot")

# ─────────────────────────── INTENTS ──────────────────────────────────
intents = discord.Intents.all()
bot = commands.Bot(command_prefix="!", intents=intents, help_command=None)
tree = bot.tree

# ─────────────────────────── MEMORY STATE ─────────────────────────────
spam_tracker    = defaultdict(lambda: defaultdict(lambda: deque(maxlen=30)))
mention_tracker = defaultdict(lambda: defaultdict(lambda: deque(maxlen=30)))
raid_tracker    = defaultdict(lambda: deque(maxlen=50))
dup_tracker     = defaultdict(dict)
mute_cache      = defaultdict(dict)
lockdown_state  = defaultdict(bool)
ticket_counter  = defaultdict(dict)

# ─────────────────────────── DB CONNECTION ────────────────────────────
_db_connection = None

async def get_db():
    global _db_connection
    if _db_connection is None:
        _db_connection = await aiosqlite.connect(DB_PATH)
        await _db_connection.execute("PRAGMA journal_mode=WAL")
    return _db_connection

async def init_db():
    db = await get_db()
    await db.executescript("""
    CREATE TABLE IF NOT EXISTS guild_settings (
        guild_id INTEGER PRIMARY KEY,
        settings TEXT NOT NULL DEFAULT '{}'
    );
    CREATE TABLE IF NOT EXISTS tickets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        guild_id INTEGER,
        channel_id INTEGER,
        user_id INTEGER,
        label TEXT,
        number INTEGER,
        created_at TEXT,
        closed INTEGER DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS ticket_panels (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        guild_id INTEGER,
        channel_id INTEGER,
        message_id INTEGER,
        category_id INTEGER,
        buttons TEXT,
        log_channel INTEGER
    );
    CREATE TABLE IF NOT EXISTS mod_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        guild_id INTEGER,
        action TEXT,
        target_id INTEGER,
        moderator_id INTEGER,
        reason TEXT,
        timestamp TEXT
    );
    CREATE TABLE IF NOT EXISTS warnings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        guild_id INTEGER,
        user_id INTEGER,
        moderator_id INTEGER,
        reason TEXT,
        timestamp TEXT
    );
    CREATE TABLE IF NOT EXISTS antiwhitelist_roles (
        guild_id INTEGER,
        role_id INTEGER,
        PRIMARY KEY (guild_id, role_id)
    );
    CREATE TABLE IF NOT EXISTS antiwhitelist_users (
        guild_id INTEGER,
        user_id INTEGER,
        PRIMARY KEY (guild_id, user_id)
    );
    """)
    await db.commit()
    log.info("Database initialized.")

async def close_db():
    global _db_connection
    if _db_connection:
        await _db_connection.close()
        _db_connection = None

# ─────────────────────────── SETTINGS ─────────────────────────────────
def default_settings():
    return {
        # Anti-Spam
        "antispam_enabled":           False,
        "antispam_msg_limit":         5,
        "antispam_window":            5,
        "antispam_action":            "mute",
        "antispam_mute_duration":     10,
        "antispam_log_channel":       None,
        "antispam_ignore_roles":      [],
        "antispam_ignore_channels":   [],
        "antispam_caps_enabled":      False,
        "antispam_caps_percent":      70,
        "antispam_caps_min_length":   10,
        "antispam_mention_limit":     5,
        "antispam_mention_window":    10,
        "antispam_duplicate_limit":   3,
        "antispam_duplicate_window":  30,
        "antispam_newline_limit":     15,
        "antispam_emoji_limit":       15,
        "antispam_attachment_limit":  5,
        "antispam_attachment_window": 10,
        # Anti-Links
        "antilinks_enabled":                False,
        "antilinks_action":                 "delete",
        "antilinks_mute_duration":          5,
        "antilinks_log_channel":            None,
        "antilinks_ignore_roles":           [],
        "antilinks_ignore_channels":        [],
        "antilinks_whitelist":              [],
        "antilinks_block_invites":          True,
        "antilinks_block_all_urls":         False,
        "antilinks_block_http_only":        False,
        "antilinks_block_shorteners":       True,
        "antilinks_block_suspicious":       True,
        "antilinks_warn_before_action":     False,
        "antilinks_warn_count_before_action": 1,
        "antilinks_log_deleted":            True,
        "antilinks_block_steam":            False,
        "antilinks_block_social":           False,
        # Anti-Raid
        "antiraid_enabled":              False,
        "antiraid_join_limit":           10,
        "antiraid_join_window":          10,
        "antiraid_action":               "lockdown",
        "antiraid_log_channel":          None,
        "antiraid_new_account_days":     7,
        "antiraid_new_account_action":   "kick",
        "antiraid_no_avatar_action":     "none",
        "antiraid_lockdown_role":        None,
        "antiraid_verification_level":   "medium",
        "antiraid_auto_unlock_minutes":  10,
        "antiraid_mention_raid_limit":   10,
        "antiraid_mention_raid_window":  5,
        "antiraid_bot_protection":       True,
        "antiraid_channel_lockdown":     True,
        # Tickets
        "ticket_log_channel":   None,
        "ticket_category":      None,
        "ticket_support_role":  None,
        "ticket_ping_role":     None,
        "ticket_close_action":  "archive",
        "ticket_dm_on_close":   True,
        # Mod
        "mod_log_channel": None,
        "muted_role":      None,
    }

async def get_settings(guild_id):
    db = await get_db()
    async with db.execute("SELECT settings FROM guild_settings WHERE guild_id=?", (guild_id,)) as cur:
        row = await cur.fetchone()
        return json.loads(row[0]) if row else {}

async def save_settings(guild_id, settings):
    db = await get_db()
    await db.execute(
        "INSERT INTO guild_settings(guild_id,settings) VALUES(?,?) "
        "ON CONFLICT(guild_id) DO UPDATE SET settings=excluded.settings",
        (guild_id, json.dumps(settings))
    )
    await db.commit()

async def get_full_settings(guild_id):
    saved    = await get_settings(guild_id)
    defaults = default_settings()
    defaults.update(saved)
    return defaults

# ─────────────────────────── WHITELIST HELPERS ────────────────────────
async def get_whitelisted_roles(guild_id):
    db = await get_db()
    async with db.execute("SELECT role_id FROM antiwhitelist_roles WHERE guild_id=?", (guild_id,)) as cur:
        return [row[0] for row in await cur.fetchall()]

async def get_whitelisted_users(guild_id):
    db = await get_db()
    async with db.execute("SELECT user_id FROM antiwhitelist_users WHERE guild_id=?", (guild_id,)) as cur:
        return [row[0] for row in await cur.fetchall()]

async def is_whitelisted(member):
    guild_id = member.guild.id
    if member.id in await get_whitelisted_users(guild_id):
        return True
    whitelisted_roles = await get_whitelisted_roles(guild_id)
    return any(role.id in whitelisted_roles for role in member.roles)

async def add_whitelisted_role(guild_id, role_id):
    db = await get_db()
    await db.execute("INSERT OR IGNORE INTO antiwhitelist_roles(guild_id,role_id) VALUES(?,?)", (guild_id, role_id))
    await db.commit()

async def remove_whitelisted_role(guild_id, role_id):
    db = await get_db()
    await db.execute("DELETE FROM antiwhitelist_roles WHERE guild_id=? AND role_id=?", (guild_id, role_id))
    await db.commit()

async def add_whitelisted_user(guild_id, user_id):
    db = await get_db()
    await db.execute("INSERT OR IGNORE INTO antiwhitelist_users(guild_id,user_id) VALUES(?,?)", (guild_id, user_id))
    await db.commit()

async def remove_whitelisted_user(guild_id, user_id):
    db = await get_db()
    await db.execute("DELETE FROM antiwhitelist_users WHERE guild_id=? AND user_id=?", (guild_id, user_id))
    await db.commit()

# ─────────────────────────── LOG HELPERS ──────────────────────────────
async def send_log(guild, channel_id, embed):
    if not channel_id:
        return
    ch = guild.get_channel(channel_id)
    if ch and isinstance(ch, discord.TextChannel):
        try:
            await ch.send(embed=embed)
        except Exception as e:
            log.error(f"Error sending log: {e}")

async def log_mod_action(guild_id, action, target_id, mod_id, reason):
    ts = datetime.now(timezone.utc).isoformat()
    db = await get_db()
    await db.execute(
        "INSERT INTO mod_logs(guild_id,action,target_id,moderator_id,reason,timestamp) VALUES(?,?,?,?,?,?)",
        (guild_id, action, target_id, mod_id, reason, ts)
    )
    await db.commit()

async def _add_warning(guild_id, user_id, mod_id, reason):
    ts = datetime.now(timezone.utc).isoformat()
    db = await get_db()
    await db.execute(
        "INSERT INTO warnings(guild_id,user_id,moderator_id,reason,timestamp) VALUES(?,?,?,?,?)",
        (guild_id, user_id, mod_id, reason, ts)
    )
    await db.commit()

async def _get_warnings(guild_id, user_id):
    db = await get_db()
    async with db.execute(
        "SELECT id,moderator_id,reason,timestamp FROM warnings WHERE guild_id=? AND user_id=? ORDER BY id DESC",
        (guild_id, user_id)
    ) as cur:
        return await cur.fetchall()

# ─────────────────────────── MUTE HELPER ──────────────────────────────
async def get_or_create_mute_role(guild, settings):
    role_id = settings.get("muted_role")
    if role_id:
        role = guild.get_role(role_id)
        if role:
            return role
    try:
        role = await guild.create_role(name="Muted", color=discord.Color.dark_gray(), reason="Security Bot")
        settings["muted_role"] = role.id
        await save_settings(guild.id, settings)
        # Deny send_messages in every channel
        for channel in guild.text_channels:
            try:
                await channel.set_permissions(role, send_messages=False, add_reactions=False)
            except Exception:
                pass
        return role
    except Exception as e:
        log.error(f"Error creating Muted role: {e}")
        return None

async def mute_member(member, duration_minutes, reason, settings):
    mute_role = await get_or_create_mute_role(member.guild, settings)
    if not mute_role:
        return False
    try:
        await member.add_roles(mute_role, reason=reason)
        mute_cache[member.guild.id][member.id] = time.time() + duration_minutes * 60
        return True
    except Exception as e:
        log.error(f"Error muting {member.id}: {e}")
        return False

# ─────────────────────────── URL DETECTION ────────────────────────────
URL_REGEX     = re.compile(r"(https?://[^\s]+|www\.[^\s]+|[a-zA-Z0-9-]+\.[a-zA-Z]{2,}(?:/[^\s]*)?)", re.IGNORECASE)
INVITE_REGEX  = re.compile(r"(discord\.gg/|discord\.com/invite/)", re.IGNORECASE)
SHORTENER_REGEX = re.compile(r"(bit\.ly|tinyurl|goo\.gl|t\.co|ow\.ly|is\.gd)", re.IGNORECASE)

def extract_urls(text):
    return [m[0] for m in URL_REGEX.findall(text)] if text else []

def is_invite(url):
    return bool(INVITE_REGEX.search(url))

def is_shortener(url):
    return bool(SHORTENER_REGEX.search(url))

def is_suspicious_url(url):
    suspicious_keywords = ["free-nitro", "steamnitro", "discordgift", "claim-your", "verify-here"]
    return any(kw in url.lower() for kw in suspicious_keywords)

# ─────────────────────────── ANTI-SPAM ────────────────────────────────
async def handle_antispam(message, settings):
    if not settings.get("antispam_enabled") or await is_whitelisted(message.author):
        return

    guild     = message.guild
    author    = message.author
    now       = time.time()
    guild_id  = guild.id
    user_id   = author.id

    # Rate check
    msgs   = spam_tracker[guild_id][user_id]
    msgs.append(now)
    window = settings.get("antispam_window", 5)
    limit  = settings.get("antispam_msg_limit", 5)
    recent = [t for t in msgs if now - t <= window]

    if len(recent) >= limit:
        action = settings.get("antispam_action", "mute")
        try:
            await message.delete()
        except Exception:
            pass
        if action == "mute":
            await mute_member(author, settings.get("antispam_mute_duration", 10), "Spam", settings)
        log_channel = settings.get("antispam_log_channel")
        embed = discord.Embed(
            title="🚫 Anti-Spam Triggered",
            description=f"{author.mention} sent {len(recent)} messages in {window}s",
            color=discord.Color.orange(),
            timestamp=datetime.now(timezone.utc)
        )
        embed.set_footer(text=f"User ID: {author.id}")
        await send_log(guild, log_channel, embed)
        return

    # Caps check
    if settings.get("antispam_caps_enabled") and len(message.content) >= settings.get("antispam_caps_min_length", 10):
        caps_count = sum(1 for c in message.content if c.isupper())
        caps_pct   = (caps_count / len(message.content)) * 100
        if caps_pct >= settings.get("antispam_caps_percent", 70):
            try:
                await message.delete()
            except Exception:
                pass
            log_channel = settings.get("antispam_log_channel")
            embed = discord.Embed(
                title="🔠 Excessive Caps Detected",
                description=f"{author.mention} — {caps_pct:.1f}% caps",
                color=discord.Color.orange(),
                timestamp=datetime.now(timezone.utc)
            )
            embed.set_footer(text=f"User ID: {author.id}")
            await send_log(guild, log_channel, embed)
            return

    # Mention spam check
    if message.mentions:
        mentions = mention_tracker[guild_id][user_id]
        mentions.append((now, len(message.mentions)))
        mention_limit  = settings.get("antispam_mention_limit", 5)
        mention_window = settings.get("antispam_mention_window", 10)
        recent_mentions = [(t, m) for t, m in mentions if now - t <= mention_window]
        total_mentions  = sum(m for _, m in recent_mentions)

        if total_mentions >= mention_limit:
            try:
                await message.delete()
            except Exception:
                pass
            if settings.get("antispam_action", "mute") == "mute":
                await mute_member(author, 10, "Mention Spam", settings)
            log_channel = settings.get("antispam_log_channel")
            embed = discord.Embed(
                title="📢 Mention Spam Detected",
                description=f"{author.mention} — {total_mentions} mentions in {mention_window}s",
                color=discord.Color.orange(),
                timestamp=datetime.now(timezone.utc)
            )
            embed.set_footer(text=f"User ID: {author.id}")
            await send_log(guild, log_channel, embed)
            return

    # Duplicate message check
    if settings.get("antispam_duplicate_limit", 3) > 0 and message.content:
        dup_key = f"{guild_id}:{user_id}"
        if not isinstance(dup_tracker.get(dup_key), deque):
            dup_tracker[dup_key] = deque(maxlen=10)
        dup_tracker[dup_key].append((now, message.content))
        dup_limit  = settings.get("antispam_duplicate_limit", 3)
        dup_window = settings.get("antispam_duplicate_window", 30)
        recent_dups = [c for t, c in dup_tracker[dup_key] if now - t <= dup_window and c == message.content]

        if len(recent_dups) >= dup_limit:
            try:
                await message.delete()
            except Exception:
                pass
            log_channel = settings.get("antispam_log_channel")
            embed = discord.Embed(
                title="🔄 Duplicate Messages Detected",
                description=f"{author.mention} — {len(recent_dups)} identical messages in {dup_window}s",
                color=discord.Color.orange(),
                timestamp=datetime.now(timezone.utc)
            )
            embed.set_footer(text=f"User ID: {author.id}")
            await send_log(guild, log_channel, embed)
            return

# ─────────────────────────── ANTI-LINKS ───────────────────────────────
async def handle_antilinks(message, settings):
    if not settings.get("antilinks_enabled") or await is_whitelisted(message.author):
        return

    urls = extract_urls(message.content)
    if not urls:
        return

    should_delete = False
    reason        = "Link Detected"

    for url in urls:
        if settings.get("antilinks_block_invites", True) and is_invite(url):
            should_delete = True
            reason = "Discord Invite Link"
            break
        if settings.get("antilinks_block_shorteners", True) and is_shortener(url):
            should_delete = True
            reason = "URL Shortener"
            break
        if settings.get("antilinks_block_suspicious", True) and is_suspicious_url(url):
            should_delete = True
            reason = "Suspicious Link"
            break
        if settings.get("antilinks_block_all_urls", False):
            should_delete = True
            reason = "URL Not Allowed"
            break

    if should_delete:
        try:
            await message.delete()
        except Exception:
            pass
        if settings.get("antilinks_log_deleted", True):
            log_channel = settings.get("antilinks_log_channel")
            embed = discord.Embed(
                title="🔗 Link Removed",
                description=f"{message.author.mention} — {reason}",
                color=discord.Color.red(),
                timestamp=datetime.now(timezone.utc)
            )
            embed.set_footer(text=f"User ID: {message.author.id}")
            await send_log(message.guild, log_channel, embed)
        action = settings.get("antilinks_action", "delete")
        if action == "mute":
            await mute_member(message.author, settings.get("antilinks_mute_duration", 5), reason, settings)

# ─────────────────────────── ANTI-RAID ────────────────────────────────
async def handle_antiraid(member, settings):
    if not settings.get("antiraid_enabled"):
        return

    guild    = member.guild
    now      = time.time()
    guild_id = guild.id

    # New account check
    new_account_days = settings.get("antiraid_new_account_days", 7)
    if member.created_at > datetime.now(timezone.utc) - timedelta(days=new_account_days):
        action = settings.get("antiraid_new_account_action", "kick")
        try:
            if action == "kick":
                await member.kick(reason=f"New account (less than {new_account_days} days old)")
            elif action == "ban":
                await member.ban(reason=f"New account (less than {new_account_days} days old)")
        except Exception:
            pass
        log_channel = settings.get("antiraid_log_channel")
        embed = discord.Embed(
            title="👶 New Account Blocked",
            description=f"{member.mention} — Account created less than {new_account_days} days ago\nAction: `{action}`",
            color=discord.Color.orange(),
            timestamp=datetime.now(timezone.utc)
        )
        embed.set_footer(text=f"User ID: {member.id}")
        await send_log(guild, log_channel, embed)
        return

    # Bot join protection
    if member.bot and settings.get("antiraid_bot_protection", True):
        try:
            await member.kick(reason="Bot protection enabled")
        except Exception:
            pass
        log_channel = settings.get("antiraid_log_channel")
        embed = discord.Embed(
            title="🤖 Unauthorized Bot Kicked",
            description=f"{member.mention} — Unauthorized bot blocked",
            color=discord.Color.orange(),
            timestamp=datetime.now(timezone.utc)
        )
        embed.set_footer(text=f"Bot ID: {member.id}")
        await send_log(guild, log_channel, embed)
        return

    # Join rate check
    joins = raid_tracker[guild_id]
    joins.append(now)
    join_window = settings.get("antiraid_join_window", 10)
    join_limit  = settings.get("antiraid_join_limit", 10)
    recent_joins = [t for t in joins if now - t <= join_window]

    if len(recent_joins) >= join_limit and not lockdown_state[guild_id]:
        lockdown_state[guild_id] = True
        if settings.get("antiraid_channel_lockdown", True):
            for channel in guild.text_channels:
                try:
                    await channel.set_permissions(guild.default_role, send_messages=False)
                except Exception:
                    pass
        auto_unlock = settings.get("antiraid_auto_unlock_minutes", 10)
        asyncio.create_task(auto_unlock_guild(guild, auto_unlock, settings))
        log_channel = settings.get("antiraid_log_channel")
        embed = discord.Embed(
            title="🚨 RAID DETECTED — LOCKDOWN ACTIVATED",
            description=f"{len(recent_joins)} joins in {join_window}s\nServer will auto-unlock in **{auto_unlock} minutes**.",
            color=discord.Color.dark_red(),
            timestamp=datetime.now(timezone.utc)
        )
        await send_log(guild, log_channel, embed)

async def auto_unlock_guild(guild, minutes, settings):
    await asyncio.sleep(minutes * 60)
    lockdown_state[guild.id] = False
    if settings.get("antiraid_channel_lockdown", True):
        for channel in guild.text_channels:
            try:
                await channel.set_permissions(guild.default_role, send_messages=None)
            except Exception:
                pass
    log_channel = settings.get("antiraid_log_channel")
    embed = discord.Embed(
        title="🔓 Lockdown Lifted",
        description="Server has been automatically unlocked.",
        color=discord.Color.green(),
        timestamp=datetime.now(timezone.utc)
    )
    await send_log(guild, log_channel, embed)

# ─────────────────────────── TICKET SYSTEM ────────────────────────────
class TicketView(discord.ui.View):
    def __init__(self):
        super().__init__(timeout=None)

    @discord.ui.button(label="📩 Open a Ticket", style=discord.ButtonStyle.primary, custom_id="ticket_open")
    async def open_ticket(self, interaction: discord.Interaction, button: discord.ui.Button):
        guild    = interaction.guild
        settings = await get_full_settings(guild.id)

        db = await get_db()
        async with db.execute(
            "SELECT id FROM tickets WHERE guild_id=? AND user_id=? AND closed=0",
            (guild.id, interaction.user.id)
        ) as cur:
            existing = await cur.fetchone()
        if existing:
            await interaction.response.send_message("❌ You already have an open ticket.", ephemeral=True)
            return

        category_id = settings.get("ticket_category")
        category    = guild.get_channel(category_id) if category_id else None

        async with db.execute(
            "SELECT COUNT(*) FROM tickets WHERE guild_id=?", (guild.id,)
        ) as cur:
            count = (await cur.fetchone())[0] + 1

        ticket_name = f"ticket-{interaction.user.name}-{count}"
        overwrites  = {
            guild.default_role: discord.PermissionOverwrite(view_channel=False),
            interaction.user:   discord.PermissionOverwrite(view_channel=True, send_messages=True, read_message_history=True),
            guild.me:           discord.PermissionOverwrite(view_channel=True, send_messages=True, manage_channels=True),
        }
        support_role_id = settings.get("ticket_support_role")
        if support_role_id:
            role = guild.get_role(support_role_id)
            if role:
                overwrites[role] = discord.PermissionOverwrite(view_channel=True, send_messages=True)

        try:
            channel = await guild.create_text_channel(
                ticket_name,
                overwrites=overwrites,
                category=category,
                reason="Ticket opened"
            )
        except Exception as e:
            await interaction.response.send_message(f"❌ Failed to create ticket channel: {e}", ephemeral=True)
            return

        ts = datetime.now(timezone.utc).isoformat()
        await db.execute(
            "INSERT INTO tickets(guild_id,channel_id,user_id,label,number,created_at) VALUES(?,?,?,?,?,?)",
            (guild.id, channel.id, interaction.user.id, "ticket", count, ts)
        )
        await db.commit()

        embed = discord.Embed(
            title="🎫 Ticket Opened",
            description=f"Welcome {interaction.user.mention}! Support will be with you shortly.\n\nDescribe your issue below.",
            color=discord.Color.blue(),
            timestamp=datetime.now(timezone.utc)
        )
        ping_role_id = settings.get("ticket_ping_role")
        ping_msg     = f"<@&{ping_role_id}>" if ping_role_id else ""
        await channel.send(content=ping_msg, embed=embed, view=CloseTicketView())
        await interaction.response.send_message(f"✅ Ticket created: {channel.mention}", ephemeral=True)

        log_ch = settings.get("ticket_log_channel")
        log_embed = discord.Embed(
            title="🎫 Ticket Opened",
            description=f"**User:** {interaction.user.mention}\n**Channel:** {channel.mention}\n**Ticket #:** {count}",
            color=discord.Color.blue(),
            timestamp=datetime.now(timezone.utc)
        )
        await send_log(guild, log_ch, log_embed)


class CloseTicketView(discord.ui.View):
    def __init__(self):
        super().__init__(timeout=None)

    @discord.ui.button(label="🔒 Close Ticket", style=discord.ButtonStyle.danger, custom_id="ticket_close")
    async def close_ticket(self, interaction: discord.Interaction, button: discord.ui.Button):
        guild    = interaction.guild
        settings = await get_full_settings(guild.id)
        db       = await get_db()

        async with db.execute(
            "SELECT id, user_id FROM tickets WHERE guild_id=? AND channel_id=? AND closed=0",
            (guild.id, interaction.channel.id)
        ) as cur:
            ticket = await cur.fetchone()

        if not ticket:
            await interaction.response.send_message("❌ This is not an active ticket channel.", ephemeral=True)
            return

        ticket_id, user_id = ticket
        await db.execute("UPDATE tickets SET closed=1 WHERE id=?", (ticket_id,))
        await db.commit()

        await interaction.response.send_message("🔒 Closing ticket...", ephemeral=False)

        if settings.get("ticket_dm_on_close"):
            try:
                user = guild.get_member(user_id) or await bot.fetch_user(user_id)
                dm_embed = discord.Embed(
                    title="🔒 Your Ticket Has Been Closed",
                    description=f"Your ticket in **{guild.name}** has been closed.",
                    color=discord.Color.red(),
                    timestamp=datetime.now(timezone.utc)
                )
                await user.send(embed=dm_embed)
            except Exception:
                pass

        log_ch = settings.get("ticket_log_channel")
        log_embed = discord.Embed(
            title="🔒 Ticket Closed",
            description=f"**Channel:** {interaction.channel.mention}\n**Closed by:** {interaction.user.mention}",
            color=discord.Color.red(),
            timestamp=datetime.now(timezone.utc)
        )
        await send_log(guild, log_ch, log_embed)

        await asyncio.sleep(3)
        try:
            await interaction.channel.delete(reason="Ticket closed")
        except Exception as e:
            log.error(f"Error deleting ticket channel: {e}")

# ─────────────────────────── EVENTS ───────────────────────────────────
@bot.event
async def on_ready():
    await init_db()
    # Re-register persistent views on restart
    bot.add_view(TicketView())
    bot.add_view(CloseTicketView())

    await bot.change_presence(
        status=discord.Status.online,
        activity=discord.Activity(type=discord.ActivityType.watching, name="for threats 🛡️")
    )

    # ── Slash command sync ──────────────────────────────────────────────
    # Clears ALL old/stale commands first, then re-registers current ones.
    # This fixes "unexpected error" on renamed or removed commands.
    if GUILD_ID:
        guild_obj = discord.Object(id=GUILD_ID)
        # Wipe stale guild commands then re-sync current ones
        tree.clear_commands(guild=guild_obj)
        await tree.sync(guild=guild_obj)
        tree.copy_global_to(guild=guild_obj)
        synced = await tree.sync(guild=guild_obj)
        log.info(f"Synced {len(synced)} commands instantly to guild {GUILD_ID}.")
    else:
        # Wipe stale global commands then re-sync
        tree.clear_commands(guild=None)
        await tree.sync()
        synced = await tree.sync()
        log.info(f"Synced {len(synced)} commands globally (may take up to 1 hour).")

    for cmd in tree.get_commands():
        log.info(f"  ✓ /{cmd.name}")

    unmute_loop.start()
    log.info(f"Bot ready: {bot.user} (ID: {bot.user.id})")

@bot.event
async def on_message(message):
    if message.author.bot or not message.guild:
        return
    settings = await get_full_settings(message.guild.id)
    await handle_antilinks(message, settings)
    await handle_antispam(message, settings)
    await bot.process_commands(message)

@bot.event
async def on_member_join(member):
    settings = await get_full_settings(member.guild.id)
    await handle_antiraid(member, settings)
    if lockdown_state[member.guild.id]:
        try:
            await member.kick(reason="Anti-Raid: Server is in lockdown")
        except Exception as e:
            log.error(f"Error kicking member during lockdown: {e}")

# ─────────────────────────── UNMUTE LOOP ──────────────────────────────
@tasks.loop(seconds=30)
async def unmute_loop():
    now = time.time()
    for guild_id, users in list(mute_cache.items()):
        guild = bot.get_guild(guild_id)
        if not guild:
            continue
        settings  = await get_full_settings(guild_id)
        mute_role = guild.get_role(settings.get("muted_role"))
        if not mute_role:
            continue
        for uid, expire_ts in list(users.items()):
            if now >= expire_ts:
                member = guild.get_member(uid)
                if member:
                    try:
                        await member.remove_roles(mute_role, reason="Mute expired")
                    except Exception:
                        pass
                del mute_cache[guild_id][uid]

# ─────────────────────────── ERROR HANDLER ────────────────────────────
@tree.error
async def on_app_command_error(interaction: discord.Interaction, error: app_commands.AppCommandError):
    if isinstance(error, app_commands.MissingPermissions):
        await interaction.response.send_message("❌ You don't have permission to use this command.", ephemeral=True)
    elif isinstance(error, app_commands.CommandOnCooldown):
        await interaction.response.send_message(f"⏳ Slow down! Try again in {error.retry_after:.1f}s.", ephemeral=True)
    else:
        log.error(f"Unhandled command error: {error}")
        if not interaction.response.is_done():
            await interaction.response.send_message("❌ An unexpected error occurred.", ephemeral=True)

# ═══════════════════════════════════════════════════════════════════════
#                        SLASH COMMANDS
# ═══════════════════════════════════════════════════════════════════════

# ─────────────────────────── STATUS ───────────────────────────────────
@tree.command(name="status", description="Show current security module status")
@app_commands.checks.has_permissions(administrator=True)
async def cmd_status(interaction: discord.Interaction):
    settings = await get_full_settings(interaction.guild.id)
    def toggle(key): return "✅ Enabled" if settings.get(key) else "❌ Disabled"

    embed = discord.Embed(
        title="🛡️ Security Bot Status",
        description=f"**Server:** {interaction.guild.name}",
        color=discord.Color.blue(),
        timestamp=datetime.now(timezone.utc)
    )
    embed.add_field(name="Anti-Spam",        value=toggle("antispam_enabled"),           inline=True)
    embed.add_field(name="Anti-Links",       value=toggle("antilinks_enabled"),           inline=True)
    embed.add_field(name="Anti-Raid",        value=toggle("antiraid_enabled"),            inline=True)
    embed.add_field(name="Caps Detection",   value=toggle("antispam_caps_enabled"),       inline=True)
    embed.add_field(name="Bot Protection",   value=toggle("antiraid_bot_protection"),     inline=True)
    embed.add_field(name="Channel Lockdown", value=toggle("antiraid_channel_lockdown"),   inline=True)

    log_ch_id = settings.get("antispam_log_channel") or settings.get("antiraid_log_channel")
    if log_ch_id:
        embed.add_field(name="Log Channel", value=f"<#{log_ch_id}>", inline=False)

    await interaction.response.send_message(embed=embed, ephemeral=True)

# ─────────────────────────── SET LOG CHANNEL ──────────────────────────
@tree.command(name="setlogchannel", description="Set the channel for all security logs")
@app_commands.describe(channel="Channel to send logs to")
@app_commands.checks.has_permissions(administrator=True)
async def cmd_set_log(interaction: discord.Interaction, channel: discord.TextChannel):
    settings = await get_full_settings(interaction.guild.id)
    settings["antispam_log_channel"]  = channel.id
    settings["antilinks_log_channel"] = channel.id
    settings["antiraid_log_channel"]  = channel.id
    settings["mod_log_channel"]       = channel.id
    settings["ticket_log_channel"]    = channel.id
    await save_settings(interaction.guild.id, settings)
    await interaction.response.send_message(f"✅ All logs will now be sent to {channel.mention}.", ephemeral=True)

# ─────────────────────────── CONFIG ANTISPAM ──────────────────────────
@tree.command(name="config_antispam", description="Configure anti-spam settings")
@app_commands.describe(
    enabled="Enable or disable anti-spam",
    msg_limit="Max messages allowed per window",
    window="Time window in seconds",
    action="Action: mute or delete",
    mute_duration="Mute duration in minutes",
    caps_enabled="Enable excessive caps detection",
    caps_percent="Caps percentage to trigger (0-100)",
    mention_limit="Max mentions before action",
    duplicate_limit="Max duplicate messages before action"
)
@app_commands.checks.has_permissions(administrator=True)
async def cmd_config_antispam(
    interaction: discord.Interaction,
    enabled:         Optional[bool] = None,
    msg_limit:       Optional[int]  = None,
    window:          Optional[int]  = None,
    action:          Optional[str]  = None,
    mute_duration:   Optional[int]  = None,
    caps_enabled:    Optional[bool] = None,
    caps_percent:    Optional[int]  = None,
    mention_limit:   Optional[int]  = None,
    duplicate_limit: Optional[int]  = None
):
    settings = await get_full_settings(interaction.guild.id)
    if enabled         is not None: settings["antispam_enabled"]          = enabled
    if msg_limit       is not None: settings["antispam_msg_limit"]        = msg_limit
    if window          is not None: settings["antispam_window"]           = window
    if action          is not None: settings["antispam_action"]           = action
    if mute_duration   is not None: settings["antispam_mute_duration"]    = mute_duration
    if caps_enabled    is not None: settings["antispam_caps_enabled"]     = caps_enabled
    if caps_percent    is not None: settings["antispam_caps_percent"]     = caps_percent
    if mention_limit   is not None: settings["antispam_mention_limit"]    = mention_limit
    if duplicate_limit is not None: settings["antispam_duplicate_limit"]  = duplicate_limit
    await save_settings(interaction.guild.id, settings)
    await interaction.response.send_message("✅ Anti-spam settings updated.", ephemeral=True)

# ─────────────────────────── CONFIG ANTILINKS ─────────────────────────
@tree.command(name="config_antilinks", description="Configure anti-link settings")
@app_commands.describe(
    enabled="Enable or disable anti-links",
    action="Action: mute or delete",
    mute_duration="How long to mute in minutes (when action is mute)",
    block_invites="Block Discord invite links",
    block_shorteners="Block URL shorteners (bit.ly, etc.)",
    block_suspicious="Block suspicious/scam links",
    block_all_urls="Block ALL URLs (very strict)",
    log_deleted="Log deleted link messages"
)
@app_commands.checks.has_permissions(administrator=True)
async def cmd_config_antilinks(
    interaction: discord.Interaction,
    enabled:          Optional[bool] = None,
    action:           Optional[str]  = None,
    mute_duration:    Optional[int]  = None,
    block_invites:    Optional[bool] = None,
    block_shorteners: Optional[bool] = None,
    block_suspicious: Optional[bool] = None,
    block_all_urls:   Optional[bool] = None,
    log_deleted:      Optional[bool] = None
):
    settings = await get_full_settings(interaction.guild.id)
    if enabled          is not None: settings["antilinks_enabled"]          = enabled
    if action           is not None: settings["antilinks_action"]           = action
    if mute_duration    is not None: settings["antilinks_mute_duration"]    = mute_duration
    if block_invites    is not None: settings["antilinks_block_invites"]    = block_invites
    if block_shorteners is not None: settings["antilinks_block_shorteners"] = block_shorteners
    if block_suspicious is not None: settings["antilinks_block_suspicious"] = block_suspicious
    if block_all_urls   is not None: settings["antilinks_block_all_urls"]   = block_all_urls
    if log_deleted      is not None: settings["antilinks_log_deleted"]      = log_deleted
    await save_settings(interaction.guild.id, settings)
    await interaction.response.send_message("✅ Anti-link settings updated.", ephemeral=True)

# ─────────────────────────── CONFIG ANTIRAID ──────────────────────────
@tree.command(name="config_antiraid", description="Configure anti-raid settings")
@app_commands.describe(
    enabled="Enable or disable anti-raid",
    join_limit="Max joins in window before lockdown",
    join_window="Time window in seconds",
    action="Action: lockdown, kick, or ban",
    new_account_days="Minimum account age in days (0 to disable)",
    new_account_action="Action for new accounts: kick or ban",
    bot_protection="Kick unauthorized bots on join",
    channel_lockdown="Lock all channels during raid",
    auto_unlock_minutes="Auto-unlock after this many minutes"
)
@app_commands.checks.has_permissions(administrator=True)
async def cmd_config_antiraid(
    interaction: discord.Interaction,
    enabled:             Optional[bool] = None,
    join_limit:          Optional[int]  = None,
    join_window:         Optional[int]  = None,
    action:              Optional[str]  = None,
    new_account_days:    Optional[int]  = None,
    new_account_action:  Optional[str]  = None,
    bot_protection:      Optional[bool] = None,
    channel_lockdown:    Optional[bool] = None,
    auto_unlock_minutes: Optional[int]  = None
):
    settings = await get_full_settings(interaction.guild.id)
    if enabled             is not None: settings["antiraid_enabled"]             = enabled
    if join_limit          is not None: settings["antiraid_join_limit"]          = join_limit
    if join_window         is not None: settings["antiraid_join_window"]         = join_window
    if action              is not None: settings["antiraid_action"]              = action
    if new_account_days    is not None: settings["antiraid_new_account_days"]    = new_account_days
    if new_account_action  is not None: settings["antiraid_new_account_action"]  = new_account_action
    if bot_protection      is not None: settings["antiraid_bot_protection"]      = bot_protection
    if channel_lockdown    is not None: settings["antiraid_channel_lockdown"]    = channel_lockdown
    if auto_unlock_minutes is not None: settings["antiraid_auto_unlock_minutes"] = auto_unlock_minutes
    await save_settings(interaction.guild.id, settings)
    await interaction.response.send_message("✅ Anti-raid settings updated.", ephemeral=True)

# ─────────────────────────── TICKET PANEL ─────────────────────────────
@tree.command(name="ticket_panel", description="Send a ticket panel to a channel")
@app_commands.describe(
    channel="Channel to post the panel in",
    title="Panel title",
    description="Panel description"
)
@app_commands.checks.has_permissions(administrator=True)
async def cmd_ticket_panel(
    interaction: discord.Interaction,
    channel: discord.TextChannel,
    title: str = "🎫 Support Tickets",
    description: str = "Click the button below to open a support ticket."
):
    embed = discord.Embed(
        title=title,
        description=description,
        color=discord.Color.blue()
    )
    embed.set_footer(text=interaction.guild.name)
    await channel.send(embed=embed, view=TicketView())
    await interaction.response.send_message(f"✅ Ticket panel posted in {channel.mention}.", ephemeral=True)

@tree.command(name="config_tickets", description="Configure the ticket system")
@app_commands.describe(
    support_role="Role to ping/give access for tickets",
    ping_role="Role to ping when a ticket is opened",
    category="Category to place ticket channels in",
    log_channel="Channel to log ticket events",
    dm_on_close="DM user when ticket is closed"
)
@app_commands.checks.has_permissions(administrator=True)
async def cmd_config_tickets(
    interaction: discord.Interaction,
    support_role: Optional[discord.Role]        = None,
    ping_role:    Optional[discord.Role]        = None,
    category:     Optional[discord.CategoryChannel] = None,
    log_channel:  Optional[discord.TextChannel] = None,
    dm_on_close:  Optional[bool]                = None
):
    settings = await get_full_settings(interaction.guild.id)
    if support_role is not None: settings["ticket_support_role"] = support_role.id
    if ping_role    is not None: settings["ticket_ping_role"]    = ping_role.id
    if category     is not None: settings["ticket_category"]     = category.id
    if log_channel  is not None: settings["ticket_log_channel"]  = log_channel.id
    if dm_on_close  is not None: settings["ticket_dm_on_close"]  = dm_on_close
    await save_settings(interaction.guild.id, settings)
    await interaction.response.send_message("✅ Ticket settings updated.", ephemeral=True)

# ─────────────────────────── WHITELIST COMMANDS ───────────────────────
@tree.command(name="whitelist_add_role", description="Exempt a role from anti-spam/links")
@app_commands.describe(role="Role to exempt")
@app_commands.checks.has_permissions(administrator=True)
async def cmd_whitelist_add_role(interaction: discord.Interaction, role: discord.Role):
    if role.id in await get_whitelisted_roles(interaction.guild.id):
        await interaction.response.send_message(f"❌ {role.mention} is already whitelisted.", ephemeral=True)
        return
    await add_whitelisted_role(interaction.guild.id, role.id)
    await interaction.response.send_message(f"✅ {role.mention} is now exempt from anti-spam/links.", ephemeral=True)

@tree.command(name="whitelist_remove_role", description="Remove a role from the exemption list")
@app_commands.describe(role="Role to remove")
@app_commands.checks.has_permissions(administrator=True)
async def cmd_whitelist_remove_role(interaction: discord.Interaction, role: discord.Role):
    if role.id not in await get_whitelisted_roles(interaction.guild.id):
        await interaction.response.send_message(f"❌ {role.mention} is not whitelisted.", ephemeral=True)
        return
    await remove_whitelisted_role(interaction.guild.id, role.id)
    await interaction.response.send_message(f"✅ {role.mention} removed from whitelist.", ephemeral=True)

@tree.command(name="whitelist_add_user", description="Exempt a user from anti-spam/links")
@app_commands.describe(user="User to exempt")
@app_commands.checks.has_permissions(administrator=True)
async def cmd_whitelist_add_user(interaction: discord.Interaction, user: discord.User):
    if user.id in await get_whitelisted_users(interaction.guild.id):
        await interaction.response.send_message(f"❌ {user.mention} is already whitelisted.", ephemeral=True)
        return
    await add_whitelisted_user(interaction.guild.id, user.id)
    await interaction.response.send_message(f"✅ {user.mention} is now exempt from anti-spam/links.", ephemeral=True)

@tree.command(name="whitelist_remove_user", description="Remove a user from the exemption list")
@app_commands.describe(user="User to remove")
@app_commands.checks.has_permissions(administrator=True)
async def cmd_whitelist_remove_user(interaction: discord.Interaction, user: discord.User):
    if user.id not in await get_whitelisted_users(interaction.guild.id):
        await interaction.response.send_message(f"❌ {user.mention} is not whitelisted.", ephemeral=True)
        return
    await remove_whitelisted_user(interaction.guild.id, user.id)
    await interaction.response.send_message(f"✅ {user.mention} removed from whitelist.", ephemeral=True)

@tree.command(name="whitelist_list", description="Show all whitelisted roles and users")
@app_commands.checks.has_permissions(administrator=True)
async def cmd_whitelist_list(interaction: discord.Interaction):
    guild_id = interaction.guild.id
    roles = await get_whitelisted_roles(guild_id)
    users = await get_whitelisted_users(guild_id)
    embed = discord.Embed(title="📋 Whitelist", color=discord.Color.blue())
    role_lines = [f"• <@&{r}>" for r in roles] or ["None"]
    user_lines = [f"• <@{u}>" for u in users] or ["None"]
    embed.add_field(name="Exempt Roles", value="\n".join(role_lines), inline=False)
    embed.add_field(name="Exempt Users", value="\n".join(user_lines), inline=False)
    await interaction.response.send_message(embed=embed, ephemeral=True)

# ─────────────────────────── IGNORE CHANNEL ───────────────────────────
@tree.command(name="ignore_channel", description="Ignore a channel for anti-spam or anti-links")
@app_commands.describe(channel="Channel to ignore", type="spam or links")
@app_commands.checks.has_permissions(administrator=True)
async def cmd_ignore(interaction: discord.Interaction, channel: discord.TextChannel, type: str = "spam"):
    settings = await get_full_settings(interaction.guild.id)
    if type.lower() == "spam":
        lst = settings.setdefault("antispam_ignore_channels", [])
        if channel.id not in lst:
            lst.append(channel.id)
    elif type.lower() == "links":
        lst = settings.setdefault("antilinks_ignore_channels", [])
        if channel.id not in lst:
            lst.append(channel.id)
    else:
        await interaction.response.send_message("❌ Type must be `spam` or `links`.", ephemeral=True)
        return
    await save_settings(interaction.guild.id, settings)
    await interaction.response.send_message(f"✅ {channel.mention} will be ignored for **{type}** detection.", ephemeral=True)

# ─────────────────────────── IGNORE CATEGORY ─────────────────────────
@tree.command(name="ignore_category", description="Ignore all channels in a category for anti-spam or anti-links")
@app_commands.describe(category="Category to ignore", type="spam or links or both")
@app_commands.checks.has_permissions(administrator=True)
async def cmd_ignore_category(interaction: discord.Interaction, category: discord.CategoryChannel, type: str = "both"):
    settings  = await get_full_settings(interaction.guild.id)
    type      = type.lower()
    channels  = [c for c in category.channels if isinstance(c, discord.TextChannel)]

    if not channels:
        await interaction.response.send_message("❌ No text channels found in that category.", ephemeral=True)
        return

    if type not in ("spam", "links", "both"):
        await interaction.response.send_message("❌ Type must be `spam`, `links`, or `both`.", ephemeral=True)
        return

    added_spam  = 0
    added_links = 0

    for channel in channels:
        if type in ("spam", "both"):
            lst = settings.setdefault("antispam_ignore_channels", [])
            if channel.id not in lst:
                lst.append(channel.id)
                added_spam += 1
        if type in ("links", "both"):
            lst = settings.setdefault("antilinks_ignore_channels", [])
            if channel.id not in lst:
                lst.append(channel.id)
                added_links += 1

    await save_settings(interaction.guild.id, settings)

    lines = [f"• {c.mention}" for c in channels]
    embed = discord.Embed(
        title="✅ Category Ignored",
        description=f"**Category:** {category.name}\n**Type:** {type}\n\n**Channels added ({len(channels)}):**\n" + "\n".join(lines),
        color=discord.Color.green(),
        timestamp=datetime.now(timezone.utc)
    )
    if type in ("spam", "both"):
        embed.add_field(name="Anti-Spam", value=f"{added_spam} channel(s) added", inline=True)
    if type in ("links", "both"):
        embed.add_field(name="Anti-Links", value=f"{added_links} channel(s) added", inline=True)

    await interaction.response.send_message(embed=embed, ephemeral=True)

# ─────────────────────────── MODERATION ───────────────────────────────
@tree.command(name="lockdown", description="Lock or unlock all channels in the server")
@app_commands.describe(unlock="Set to True to unlock instead of lock", reason="Reason")
@app_commands.checks.has_permissions(administrator=True)
async def cmd_lockdown(interaction: discord.Interaction, unlock: bool = False, reason: str = "Manual lockdown"):
    guild = interaction.guild
    if unlock:
        for channel in guild.text_channels:
            try:
                ow = channel.overwrites_for(guild.default_role)
                ow.send_messages = None
                await channel.set_permissions(guild.default_role, overwrite=ow, reason=reason)
            except Exception:
                pass
        lockdown_state[guild.id] = False
        await interaction.response.send_message("🔓 Server unlocked.", ephemeral=True)
    else:
        for channel in guild.text_channels:
            try:
                ow = channel.overwrites_for(guild.default_role)
                ow.send_messages = False
                await channel.set_permissions(guild.default_role, overwrite=ow, reason=reason)
            except Exception:
                pass
        lockdown_state[guild.id] = True
        await interaction.response.send_message("🔒 Server locked down.", ephemeral=True)

@tree.command(name="mute", description="Mute a user")
@app_commands.describe(user="User to mute", duration="Duration in minutes", reason="Reason")
@app_commands.checks.has_permissions(moderate_members=True)
async def cmd_mute(interaction: discord.Interaction, user: discord.Member, duration: int = 10, reason: str = "No reason provided"):
    settings = await get_full_settings(interaction.guild.id)
    success  = await mute_member(user, duration, reason, settings)
    if success:
        await interaction.response.send_message(f"🔇 {user.mention} muted for **{duration} minutes**. Reason: {reason}", ephemeral=True)
        await log_mod_action(interaction.guild.id, "mute", user.id, interaction.user.id, reason)
    else:
        await interaction.response.send_message("❌ Failed to mute user. Check bot permissions and role hierarchy.", ephemeral=True)

@tree.command(name="unmute", description="Unmute a user")
@app_commands.describe(user="User to unmute")
@app_commands.checks.has_permissions(moderate_members=True)
async def cmd_unmute(interaction: discord.Interaction, user: discord.Member):
    settings     = await get_full_settings(interaction.guild.id)
    mute_role_id = settings.get("muted_role")
    if not mute_role_id:
        await interaction.response.send_message("❌ No mute role configured.", ephemeral=True)
        return
    mute_role = interaction.guild.get_role(mute_role_id)
    if mute_role and mute_role in user.roles:
        await user.remove_roles(mute_role, reason="Unmuted by moderator")
        mute_cache[interaction.guild.id].pop(user.id, None)
        await interaction.response.send_message(f"🔊 {user.mention} has been unmuted.", ephemeral=True)
        await log_mod_action(interaction.guild.id, "unmute", user.id, interaction.user.id, "Manually unmuted")
    else:
        await interaction.response.send_message("❌ That user is not muted.", ephemeral=True)

@tree.command(name="kick", description="Kick a user from the server")
@app_commands.describe(user="User to kick", reason="Reason")
@app_commands.checks.has_permissions(kick_members=True)
async def cmd_kick(interaction: discord.Interaction, user: discord.Member, reason: str = "No reason provided"):
    try:
        await user.kick(reason=reason)
        await interaction.response.send_message(f"👢 {user.mention} has been kicked. Reason: {reason}", ephemeral=True)
        await log_mod_action(interaction.guild.id, "kick", user.id, interaction.user.id, reason)
    except Exception as e:
        await interaction.response.send_message(f"❌ Failed to kick: {e}", ephemeral=True)

@tree.command(name="ban", description="Ban a user from the server")
@app_commands.describe(user="User to ban", reason="Reason", delete_days="Days of messages to delete (0-7)")
@app_commands.checks.has_permissions(ban_members=True)
async def cmd_ban(interaction: discord.Interaction, user: discord.Member, reason: str = "No reason provided", delete_days: int = 0):
    try:
        await user.ban(reason=reason, delete_message_days=min(delete_days, 7))
        await interaction.response.send_message(f"🔨 {user.mention} has been banned. Reason: {reason}", ephemeral=True)
        await log_mod_action(interaction.guild.id, "ban", user.id, interaction.user.id, reason)
    except Exception as e:
        await interaction.response.send_message(f"❌ Failed to ban: {e}", ephemeral=True)

@tree.command(name="unban", description="Unban a user by their ID")
@app_commands.describe(user_id="User ID to unban", reason="Reason")
@app_commands.checks.has_permissions(ban_members=True)
async def cmd_unban(interaction: discord.Interaction, user_id: str, reason: str = "No reason provided"):
    try:
        await interaction.guild.unban(discord.Object(id=int(user_id)), reason=reason)
        await interaction.response.send_message(f"✅ User `{user_id}` has been unbanned.", ephemeral=True)
    except Exception as e:
        await interaction.response.send_message(f"❌ Failed to unban: {e}", ephemeral=True)

@tree.command(name="warn", description="Warn a user")
@app_commands.describe(user="User to warn", reason="Reason for warning")
@app_commands.checks.has_permissions(moderate_members=True)
async def cmd_warn(interaction: discord.Interaction, user: discord.Member, reason: str = "No reason provided"):
    await _add_warning(interaction.guild.id, user.id, interaction.user.id, reason)
    await interaction.response.send_message(f"⚠️ {user.mention} has been warned: {reason}", ephemeral=True)
    await log_mod_action(interaction.guild.id, "warn", user.id, interaction.user.id, reason)
    try:
        dm_embed = discord.Embed(
            title=f"⚠️ Warning from {interaction.guild.name}",
            description=f"**Reason:** {reason}",
            color=discord.Color.yellow(),
            timestamp=datetime.now(timezone.utc)
        )
        await user.send(embed=dm_embed)
    except Exception:
        pass

@tree.command(name="warnings", description="View warnings for a user")
@app_commands.describe(user="User to check")
@app_commands.checks.has_permissions(moderate_members=True)
async def cmd_warnings(interaction: discord.Interaction, user: discord.Member):
    warnings = await _get_warnings(interaction.guild.id, user.id)
    if not warnings:
        await interaction.response.send_message(f"✅ {user.mention} has no warnings.", ephemeral=True)
        return
    warn_list = "\n".join([f"`{i+1}.` {w[2]} — <@{w[1]}> on {w[3][:10]}" for i, w in enumerate(warnings[:15])])
    embed = discord.Embed(
        title=f"⚠️ Warnings for {user.display_name}",
        description=warn_list,
        color=discord.Color.orange()
    )
    embed.set_footer(text=f"Total: {len(warnings)} warning(s)")
    await interaction.response.send_message(embed=embed, ephemeral=True)

@tree.command(name="clearwarnings", description="Clear all warnings for a user")
@app_commands.describe(user="User to clear warnings for")
@app_commands.checks.has_permissions(administrator=True)
async def cmd_clearwarnings(interaction: discord.Interaction, user: discord.Member):
    db = await get_db()
    await db.execute("DELETE FROM warnings WHERE guild_id=? AND user_id=?", (interaction.guild.id, user.id))
    await db.commit()
    await interaction.response.send_message(f"✅ Cleared all warnings for {user.mention}.", ephemeral=True)

@tree.command(name="purge", description="Delete recent messages in this channel")
@app_commands.describe(amount="Number of messages to delete (max 100)")
@app_commands.checks.has_permissions(manage_messages=True)
async def cmd_purge(interaction: discord.Interaction, amount: int = 10):
    amount  = min(max(amount, 1), 100)
    await interaction.response.defer(ephemeral=True)
    deleted = await interaction.channel.purge(limit=amount)
    await interaction.followup.send(f"🗑️ Deleted **{len(deleted)}** messages.", ephemeral=True)

# ─────────────────────────── FORCE SYNC ──────────────────────────────
@tree.command(name="sync", description="Force re-sync all slash commands (Owner only)")
@app_commands.checks.has_permissions(administrator=True)
async def cmd_sync(interaction: discord.Interaction):
    await interaction.response.defer(ephemeral=True)
    try:
        guild_obj = discord.Object(id=interaction.guild.id)
        tree.clear_commands(guild=guild_obj)
        await tree.sync(guild=guild_obj)
        tree.copy_global_to(guild=guild_obj)
        synced = await tree.sync(guild=guild_obj)
        await interaction.followup.send(f"✅ Force synced **{len(synced)}** commands. Fully close and reopen Discord to see changes.", ephemeral=True)
    except Exception as e:
        await interaction.followup.send(f"❌ Sync failed: {e}", ephemeral=True)

# ─────────────────────────── MAIN ─────────────────────────────────────
async def main():
    try:
        await bot.start(TOKEN)
    finally:
        await close_db()

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        log.info("Bot shutting down gracefully...")
