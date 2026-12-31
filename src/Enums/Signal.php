<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Enums;

enum Signal: string
{
    /** The visitor sent the key to a web shell ARTEX plants, so the server may already be breached. */
    case WebShellKey = 'web_shell_key';
    case ArtexMarker = 'artex_marker';
    case Honeypot = 'honeypot';
    case PathGuessing = 'path_guessing';
    case PasswordSpraying = 'password_spraying';
    /** The visitor acted on the notice in a refusal: an AI agent read it and requested its URL, or sent its text back. */
    case NoticeFollowed = 'notice_followed';

    case LinkedTool = 'linked_tool';
    case MadeUpName = 'made_up_name';
    case SlowPathGuessing = 'slow_path_guessing';
    case SlowPasswordSpraying = 'slow_password_spraying';
    case PrivilegedField = 'privileged_field';
    case UnsignedToken = 'unsigned_token';

    case DistributedPasswordSpraying = 'distributed_password_spraying';
    case OutboundRequest = 'outbound_request';

    /**
     * A strong sign blocks by itself. Any other needs a second, different sign from the same client.
     */
    public function isStrong(): bool
    {
        return in_array($this, [self::WebShellKey, self::ArtexMarker, self::Honeypot, self::PathGuessing, self::PasswordSpraying, self::NoticeFollowed], true);
    }

    /**
     * Which of the block times in Settings::BLOCK_FOR applies.
     */
    public function blockKind(): string
    {
        return match ($this) {
            self::WebShellKey, self::ArtexMarker => 'artex',
            self::Honeypot, self::NoticeFollowed => 'honeypot',
            self::PasswordSpraying => 'failed_logins',
            self::PathGuessing => 'missing_pages',
            default => 'weak_signs',
        };
    }
}
