<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * Signature database (excluded from scans because it contains the patterns themselves).
 *
 * Signature database. Each signature: [ regex, weight(1-10), label, category ]
 */
class MWS_Signatures {

    public static function critical() {
        return array(
            // --- GECKO SHELL / HEX OBFUSCATED FILE MANAGER ---
            'gecko_shell_hex_array' => array(
                '/\$Array\s*=\s*\[\s*\'[0-9a-f]{32,}\'\s*,\s*\'[0-9a-f]{32,}\'\s*,/i',
                10,
                'Hex-encoded array (Gecko/GeckoPro shell) - full file manager backdoor with terminal access',
                'code_execution'
            ),
            'gecko_shell_functions' => array(
                '/\b(unhex|hex)\s*\(\s*\$Array\s*\[/i',
                9,
                'Hex encoding/decoding functions used in Gecko/GeckoPro web shells',
                'code_execution'
            ),
            'gecko_shell_ui' => array(
                '/Gecko\s*\[\s*<\?=\s*\$_(SERVER|GET|POST)\[.+\]\s*>\s*\]/i',
                10,
                'Gecko shell HTML interface header - file manager with GUI',
                'code_execution'
            ),
            'gecko_terminal' => array(
                '/tool-menu.*Terminal.*root-terminal.*Auto Root/i',
                9,
                'Gecko shell terminal with auto-root privilege escalation',
                'code_execution'
            ),
            'move_uploaded_file_gecko' => array(
                '/move_uploaded_file\s*\(\s*\$tmp_name\s*,\s*__DIR__\s*\.\s*"\/"\s*\.\s*\$name_file/i',
                8,
                'File upload to current directory (shell uploader)',
                'file_dropper'
            ),
            'pwnkit_exploit' => array(
                '/pwnkit.*uid=0\(root\)|chmod\s+\+x\s+pwnkit/i',
                10,
                'Local privilege escalation attempt (pwnkit/CVE-2021-4034)',
                'code_execution'
            ),
            'symlink_domain' => array(
                '/function\s+symlinkDomain\s*\(\)\s*\{\s*\$d0mains\s*=\s*@file\s*\(\s*"\/etc\/named\.conf"/i',
                8,
                'Attempts to read /etc/named.conf (domain enumeration)',
                'network'
            ),
            'gecko_perms' => array(
                '/function\s+perms\s*\(.*fileperms\s*\(/i',
                7,
                'File permission display function used in Gecko shells',
                'code_execution'
            ),
            'gecko_formatSize' => array(
                '/function\s+formatSize\s*\(.*<span\s+class="file-size">/i',
                7,
                'File size formatting used in Gecko web shells',
                'code_execution'
            ),
            'gecko_unlinkDir' => array(
                '/function\s+unlinkDir\s*\(.*\$GLOBALS\[\'fungsi\'\]\[30\]/i',
                9,
                'Recursive directory deletion used in Gecko shells',
                'file_dropper'
            ),

            // --- GOTO + OBFUSCATED PHP ---
            'goto_obfuscated' => array(
                '/goto\s+[a-zA-Z0-9_]+\s*;\s*[a-zA-Z0-9_]+\s*:\s*\$[a-zA-Z0-9_]+\s*=\s*\!empty\(\$_SERVER\[/i',
                10,
                'Goto-based obfuscated backdoor with encoded server checks',
                'code_execution'
            ),
            'octal_hex_encoding' => array(
                '/(?:\\\\x[0-9a-f]{2}){6,}|(?:\\\\[0-7]{3}){6,}/i',
                4,
                'Octal/hex encoded strings used for obfuscation',
                'obfuscation'
            ),
            'server_cloaking_check' => array(
                '/\$_SERVER\["(?:\\\\x[0-9a-f]{2}|\\\\[0-7]{3})[^"\]]*"\]\s*!==/i',
                9,
                'Cloaking check using encoded server values',
                'cloaking'
            ),
            'random_var_goto_loop' => array(
                '/goto\s+[a-zA-Z0-9_]+\s*;\s*[a-zA-Z0-9_]+\s*:\s*\$[a-zA-Z0-9_]+\s*=\s*/i',
                9,
                'Goto-based control flow obfuscation - common in modern backdoors',
                'code_execution'
            ),
            'multiple_encoded_strings' => array(
                '/("\\\\x[0-9a-f]{2}"\s*\.\s*){3,}|("\\\\[0-9]{3}"\s*\.\s*){3,}/i',
                8,
                'Multiple concatenated encoded strings - heavy obfuscation',
                'obfuscation'
            ),

            // --- Direct code execution / classic webshells ---
            'eval_base64' => array(
                '/eval\s*\(\s*base64_decode\s*\(/i',
                9,
                'eval(base64_decode()) - classic backdoor loader',
                'code_execution'
            ),
            'eval_gzinflate' => array(
                '/eval\s*\(\s*gzinflate\s*\(/i',
                9,
                'eval(gzinflate()) - compressed payload loader',
                'code_execution'
            ),
            'eval_gzuncompress' => array(
                '/eval\s*\(\s*gzuncompress\s*\(/i',
                9,
                'eval(gzuncompress()) - compressed payload loader',
                'code_execution'
            ),
            'eval_str_rot13' => array(
                '/eval\s*\(\s*str_rot13\s*\(/i',
                8,
                'eval(str_rot13()) - obfuscated payload loader',
                'code_execution'
            ),
            'assert_eval' => array(
                '/assert\s*\(\s*[\'"]?\s*(base64_decode|gzinflate|str_rot13|eval)/i',
                9,
                'assert() used as eval() - legacy PHP backdoor trick',
                'code_execution'
            ),
            'create_function_bd' => array(
                '/create_function\s*\(.{0,60}(base64_decode|eval)/is',
                8,
                'create_function() dynamic backdoor',
                'code_execution'
            ),
            'preg_replace_e' => array(
                '/preg_replace\s*\(\s*[\'"].{0,40}\/e[\'"]/i',
                9,
                'preg_replace() with /e modifier - remote code execution',
                'code_execution'
            ),
            'system_exec_post' => array(
                '/(system|shell_exec|passthru|exec|proc_open|popen)\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)/i',
                10,
                'Direct OS command execution from user input',
                'code_execution'
            ),
            'eval_post_get' => array(
                '/eval\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)/i',
                10,
                'eval() directly on request data - webshell',
                'code_execution'
            ),
            'known_shell_marker' => array(
                '/(FilesMan|c99shell|r57shell|WSO\s*Shell|b374k|Weevely|indoxploit|Ghost Shell|Alfa Shell|MadExploits)/i',
                10,
                'Known public webshell signature',
                'code_execution'
            ),
            'fopo_backdoor' => array(
                '/\$GLOBALS\s*\[\s*[\'"][a-z0-9_]{1,3}[\'"]\s*\]\s*=\s*[\'"](base64_decode|eval|assert)/i',
                8,
                'Obfuscated globals-based loader',
                'code_execution'
            ),
            'chr_concat_eval' => array(
                '/eval\s*\(\s*(chr\s*\(\s*\d+\s*\)\s*\.\s*){5,}/i',
                9,
                'eval() built from chr() concatenation - heavy obfuscation',
                'code_execution'
            ),
            'curl_exec_eval' => array(
                '/eval\s*\(\s*curl_exec\s*\(/i',
                9,
                'Executes remotely fetched code directly',
                'code_execution'
            ),
            'file_get_contents_eval' => array(
                '/eval\s*\(\s*file_get_contents\s*\(/i',
                8,
                'Executes code fetched from a remote/local file',
                'code_execution'
            ),

            // --- User / account tampering ---
            'wp_insert_user_admin' => array(
                '/wp_insert_user\s*\(.{0,250}(administrator)/is',
                9,
                'Creates a new user account with administrator privileges',
                'user_manipulation'
            ),
            'wp_create_user_call' => array(
                '/wp_create_user\s*\(/i',
                6,
                'Creates a new WordPress user account programmatically',
                'user_manipulation'
            ),
            'set_role_admin' => array(
                '/(->set_role|->add_role|add_cap)\s*\(\s*[\'"]administrator[\'"]/i',
                9,
                'Grants administrator role/capability to a user account',
                'user_manipulation'
            ),
            'wp_update_user_admin' => array(
                '/wp_update_user\s*\(.{0,250}(administrator|role)/is',
                8,
                'Modifies an existing user, including role/permissions',
                'user_manipulation'
            ),
            'direct_user_pass_sql' => array(
                '/UPDATE\s+.{0,10}wp_users.{0,150}user_pass/is',
                9,
                'Directly rewrites a user password in the database, bypassing normal WordPress security hooks',
                'user_manipulation'
            ),
            'direct_user_pass_wpdb' => array(
                '/\$wpdb\s*->\s*update\s*\(\s*.{0,30}users.{0,150}user_pass/is',
                9,
                'Directly rewrites a user password via $wpdb->update()',
                'user_manipulation'
            ),
            'wp_capabilities_meta' => array(
                '/update_user_meta\s*\(.{0,80}wp_capabilities.{0,80}administrator/is',
                9,
                'Silently upgrades a user account to administrator via user meta',
                'user_manipulation'
            ),
            'grant_hidden_admin' => array(
                '/if\s*\(\s*isset\s*\(\s*\$_(GET|POST|REQUEST)\s*\[.{0,40}\]\s*\)\s*\)\s*\{[^}]{0,150}(wp_insert_user|set_role|user_pass)/is',
                10,
                'Creates/escalates a user account triggered by an incoming request parameter - typical hidden-admin backdoor',
                'user_manipulation'
            ),

            // --- .htaccess abuse ---
            'htaccess_write' => array(
                '/(file_put_contents|fwrite|fopen)\s*\(.{0,80}\.htaccess/is',
                5,
                'Writes or rewrites a .htaccess file (common in legitimate plugins too - only concerning combined with other findings)',
                'htaccess_abuse'
            ),
            'htaccess_mass_generate' => array(
                '/(glob|scandir|readdir)\s*\(.{0,300}\.htaccess/is',
                9,
                'Loops through multiple folders and writes .htaccess files into each one - mass .htaccess injector behavior seen in self-spreading infections',
                'htaccess_abuse'
            ),
            'htaccess_redirect_rule' => array(
                '/RewriteRule[^\\n]{0,120}(https?:\/\/)[^\s\'"]+[^\\n]{0,20}\[R\s*=\s*30[12]/i',
                8,
                'Injects a hard external redirect rule into .htaccess',
                'htaccess_abuse'
            ),
            'htaccess_deny_all' => array(
                '/Deny\s+from\s+all.*<FilesMatch/i',
                4,
                '.htaccess with file restrictions - may be legitimate, review context',
                'htaccess_abuse'
            ),

            // --- Redirect injection ---
            'meta_refresh_inject' => array(
                '/<meta[^>]+http-equiv\s*=\s*[\'"]refresh[\'"][^>]+url\s*=\s*https?:\/\//i',
                6,
                'Injects a meta-refresh redirect to an external site',
                'redirect_injection'
            ),
            'js_forced_redirect' => array(
                '/(window|top|document)\.location(\.href)?\s*=\s*[\'"]https?:\/\//i',
                4,
                'Forces the browser to redirect to another URL via JavaScript',
                'redirect_injection'
            ),
            'php_header_redirect_obfuscated' => array(
                '/header\s*\(\s*[\'"]Location:\s*[\'"]\s*\.\s*(base64_decode|gzinflate|str_rot13)/i',
                8,
                'Redirects visitors to a URL that is itself decoded/obfuscated - hides the destination from a casual code read',
                'redirect_injection'
            ),
            'php_header_redirect_plain' => array(
                '/header\s*\(\s*[\'"]Location:\s*https?:\/\//i',
                3,
                'Redirects visitors to another URL (common in legitimate code too - review context)',
                'redirect_injection'
            ),

            // --- File/folder droppers (self-replication) ---
            'root_file_dropper' => array(
                '/(file_put_contents|fopen)\s*\(\s*(ABSPATH|__DIR__|dirname\s*\(\s*__FILE__\s*\))\s*\.\s*[\'"]\/[a-z0-9_-]+\.php/i',
                7,
                'Writes a new PHP file directly into a core WordPress directory',
                'file_dropper'
            ),
            'mass_php_writer_loop' => array(
                '/for(each)?\s*\([^)]{0,100}\)\s*\{[^}]{0,200}(file_put_contents|fwrite|copy)\s*\([^)]{0,150}\.(php\d?|phtml|htaccess)[\'"]/is',
                8,
                'Loop that writes multiple PHP/.htaccess files automatically - typical of malware that spreads copies of itself across your site',
                'file_dropper'
            ),
            'mkdir_hidden_folder' => array(
                '/mkdir\s*\(\s*.{0,60}[\'"]\.[a-z0-9_-]+[\'"]/i',
                5,
                'Creates a hidden (dot-prefixed) folder',
                'file_dropper'
            ),
            'file_put_contents_b64' => array(
                '/file_put_contents\s*\(.{0,80}base64_decode/is',
                6,
                'Writes a decoded payload to disk',
                'file_dropper'
            ),
            'wp_upload_remote' => array(
                '/move_uploaded_file\s*\(.{0,120}\.php/is',
                6,
                'Uploads a .php file - possible unrestricted upload shell',
                'file_dropper'
            ),
        );
    }

    public static function suspicious() {
        return array(
            'base64_long' => array(
                '/base64_decode\s*\(\s*[\'"][A-Za-z0-9+\/=]{200,}[\'"]\s*\)/',
                5,
                'Very long inline base64 blob - may be legitimate but review',
                'obfuscation'
            ),
            'gzinflate_only' => array(
                '/gzinflate\s*\(\s*base64_decode/i',
                6,
                'Compressed+encoded payload (loader pattern without direct eval)',
                'obfuscation'
            ),
            'str_replace_eval' => array(
                '/str_replace\s*\(.{0,60}\)\s*;\s*eval\s*\(/is',
                6,
                'String rebuilt then eval()d - obfuscation technique',
                'obfuscation'
            ),
            'str_rot13_only' => array(
                '/str_rot13\s*\(\s*[\'"][a-zA-Z0-9+\/=]{40,}[\'"]/i',
                4,
                'Long ROT13-encoded string',
                'obfuscation'
            ),
            'hex_var_func' => array(
                '/\$\{\s*"\\\\x[0-9a-f]{2}/i',
                5,
                'Hex-obfuscated variable/function name (common in packed shells)',
                'obfuscation'
            ),
            'double_var_func' => array(
                '/\$\$[a-zA-Z_][a-zA-Z0-9_]*\s*\(/',
                4,
                'Variable variables used as function call - common obfuscation',
                'obfuscation'
            ),
            'suspicious_filename_func' => array(
                '/function\s+(wp_temp_setup|wp_check_updates_temp|theme_check_data|_gs_version|wp_is_ver)\s*\(/i',
                5,
                'Function name mimicking WP core naming to blend in',
                'obfuscation'
            ),
            'suspicious_ua_check' => array(
                '/\$_SERVER\s*\[\s*[\'"]HTTP_USER_AGENT[\'"]\s*\].{0,80}(googlebot|bingbot)/is',
                4,
                'Cloaking - serves different content to search bots than real visitors',
                'cloaking'
            ),
            'remote_include' => array(
                '/(include|require)(_once)?\s*\(\s*[\'"]https?:\/\//i',
                7,
                'Includes and runs a remote PHP file over the network (RFI)',
                'network'
            ),
            'wp_ajax_no_nonce' => array(
                '/add_action\s*\(\s*[\'"]wp_ajax_nopriv_[a-z0-9_]+[\'"]\s*,.{0,80}(eval|system|exec)/is',
                8,
                'Unauthenticated AJAX hook wired to code execution',
                'code_execution'
            ),
            'mail_spam_loop' => array(
                '/for\s*\(.{0,60}\)\s*\{\s*.{0,80}mail\s*\(/is',
                5,
                'Loop sending mail() - possible spam script',
                'other'
            ),
            'iframe_hidden' => array(
                '/<iframe[^>]+(display\s*:\s*none|width\s*=\s*["\']?0|height\s*=\s*["\']?0)/i',
                6,
                'Hidden iframe injection',
                'redirect_injection'
            ),
        );
    }

    public static function all() {
        return self::critical() + self::suspicious();
    }

    public static function suspicious_paths() {
        return array(
            '#wp-content/uploads/.*\.php$#i' => array(
                8,
                'PHP file inside uploads/ - uploads should never execute PHP',
                'disguise'
            ),
            '#wp-content/uploads/.*\.(phtml|php[0-9]|phar)$#i' => array(
                8,
                'PHP-executable variant extension inside uploads/',
                'disguise'
            ),
            '#/\.[a-z0-9_-]+\.php$#i' => array(
                6,
                'Dot-hidden PHP file (hidden from normal directory listings)',
                'disguise'
            ),
            '#wp-includes/[a-z0-9_-]+\.ico\.php$#i' => array(
                7,
                'Double-extension disguise (.ico.php) inside wp-includes',
                'disguise'
            ),
            '#wp-content/themes/[^/]+/[a-z0-9_-]{1,4}\.php$#i' => array(
                3,
                'Very short cryptic filename in theme root - common shell naming',
                'disguise'
            ),
            '#wp-content/plugins/[^/]+/wp/[a-zA-Z0-9_]+\.php$#i' => array(
                9,
                'PHP file inside a "wp" subfolder within a plugin - common backdoor hiding spot',
                'disguise'
            ),
            '#wp-content/upgrade-temp-backup/.*\.php$#i' => array(
                8,
                'PHP file inside upgrade-temp-backup directory - suspicious location for backdoors',
                'disguise'
            ),
            '#.*/wp/[a-zA-Z0-9_]{6,}\.php$#i' => array(
                7,
                'Randomly named PHP file inside "wp" directory - typical backdoor naming pattern',
                'disguise'
            ),
        );
    }

    public static function get_critical() {
        return self::critical();
    }

    public static function get_suspicious() {
        return self::suspicious();
    }

    public static function get_path_signatures() {
        return self::suspicious_paths();
    }

    public static function get_by_category( $category ) {
        $all = self::all();
        $result = array();
        foreach ( $all as $key => $sig ) {
            if ( isset( $sig[3] ) && $sig[3] === $category ) {
                $result[ $key ] = $sig;
            }
        }
        return $result;
    }

    public static function get_categories() {
        return array(
            'code_execution',
            'user_manipulation',
            'htaccess_abuse',
            'redirect_injection',
            'file_dropper',
            'obfuscation',
            'cloaking',
            'network',
            'disguise',
            'other'
        );
    }

    public static function get_category_label( $category ) {
        $labels = array(
            'code_execution'    => '⚠️ Code Execution',
            'user_manipulation' => '👤 User Manipulation',
            'htaccess_abuse'    => '🔒 .htaccess Abuse',
            'redirect_injection' => '↗️ Redirect Injection',
            'file_dropper'      => '📁 File Dropper',
            'obfuscation'       => '🔀 Obfuscation',
            'cloaking'          => '🎭 Cloaking',
            'network'           => '🌐 Network Activity',
            'disguise'          => '🎨 Disguise',
            'other'             => '📌 Other'
        );
        return isset( $labels[ $category ] ) ? $labels[ $category ] : $category;
    }

    public static function get_risk_level( $weight ) {
        if ( $weight >= 9 ) {
            return '🔴 CRITICAL';
        } elseif ( $weight >= 6 ) {
            return '🟠 HIGH';
        } elseif ( $weight >= 4 ) {
            return '🟡 MEDIUM';
        } else {
            return '🟢 LOW';
        }
    }

    public static function get_verdict( $signature_key, $category, $weight ) {
        if ( strpos( $signature_key, 'gecko' ) !== false ) {
            return '⚠️ Gecko web shell detected! This is a full-featured file manager backdoor that allows attackers to browse files, upload malware, execute system commands, change file permissions, and attempt privilege escalation to root. IMMEDIATELY quarantine this file.';
        }
        if ( strpos( $signature_key, 'goto' ) !== false ) {
            return '⚠️ Obfuscated backdoor using goto statements detected. This is a modern obfuscation technique used to hide malicious code from security scanners and evade detection.';
        }
        $verdicts = array(
            'eval_base64' => 'This file contains eval() with base64_decode() - a common technique used to execute hidden PHP code.',
            'eval_gzinflate' => 'This file contains eval() with gzinflate() - used to execute compressed/obfuscated PHP code.',
            'system_exec_post' => 'This file can execute system commands directly from user input - a serious backdoor that can compromise your entire server.',
            'known_shell_marker' => 'This file contains signatures of known public web shells (c99, r57, WSO, etc.) - immediate removal required.',
            'wp_insert_user_admin' => 'This code can create new administrator accounts without your knowledge - an attacker could lock you out of your own site.',
            'grant_hidden_admin' => 'This code creates hidden administrator accounts triggered by URL parameters - a sophisticated backdoor that creates persistent access.',
            'htaccess_mass_generate' => 'This code loops through folders and writes .htaccess files - used in self-spreading infections to block other malware or redirect visitors.',
            'root_file_dropper' => 'This code writes new PHP files directly into core WordPress directories - a file dropper that installs additional backdoors.',
            'mass_php_writer_loop' => 'This code uses loops to write multiple PHP files - typical of self-replicating malware that spreads copies of itself.',
        );
        return isset( $verdicts[ $signature_key ] ) ? $verdicts[ $signature_key ] : 'Suspicious code pattern detected - review this file manually.';
    }
}
