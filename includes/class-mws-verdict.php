<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * Turns a pile of regex hits into one plain-language verdict per file:
 * "is this actually malicious, and what does it do" - instead of a raw
 * table of signature names that only means something to a developer.
 */
class MWS_Verdict {

	/**
	 * Categories that, on their own, mean confirmed dangerous behavior
	 * (not just "looks obfuscated"). If any hit in these categories has
	 * weight >= its threshold, the file is a hard MALICIOUS verdict.
	 */
	private static $confirmed_categories = array(
		'code_execution'    => 7,
		'user_manipulation' => 7,
		'htaccess_abuse'    => 7,
		'file_dropper'      => 7,
		'redirect_injection'=> 8, // redirects alone are common in legit code, needs high weight
	);

	private static $category_explanations = array(
		'code_execution'    => 'This file can run attacker-supplied code on your server (a backdoor/webshell) — whoever has the matching password or request parameter can execute commands as if they were logged into your server.',
		'user_manipulation' => 'This file can create or modify WordPress user accounts — including creating hidden administrator accounts or changing a password directly in the database, bypassing your login and WordPress\'s own security checks.',
		'htaccess_abuse'    => 'This file writes/rewrites .htaccess files — attackers use this to silently redirect your visitors, hide malicious files from being blocked, or reinfect the site after cleanup.',
		'redirect_injection'=> 'This file redirects visitors to another website/URL — commonly used to send your traffic to spam, phishing, or scam pages.',
		'file_dropper'      => 'This file creates new files or folders on your server, sometimes in a loop across many directories — a sign of malware copying itself so it survives even if you delete the original file.',
		'obfuscation'       => 'This file uses encoding/compression tricks (base64, gzinflate, hex, etc.) commonly used to hide malicious code from casual inspection. On its own this is not proof of malice — some legitimate minified/packed libraries do this too — but it deserves a manual look.',
		'cloaking'          => 'This file shows different content depending on who is visiting (e.g. search engine bots vs real people) — a technique used to hide spam/malicious content from site owners and scanners while still serving it to search engines or targeted visitors.',
		'network'           => 'This file fetches and runs code from an external URL over the network — meaning its actual behavior can change at any time from a server you don\'t control.',
		'disguise'          => 'This file is named or placed in a way designed to blend in or avoid detection (e.g. a PHP file inside the uploads folder, or a double file extension).',
		'other'             => 'This file contains a pattern commonly seen in spam/malware scripts.',
		'modified'          => 'This file is different from the official release published on WordPress.org, or is not part of it at all. If you did not edit it yourself, restore the official copy.',
	);

	private static $category_icons = array(
		'code_execution'    => 'Remote code execution',
		'user_manipulation' => 'Account/password tampering',
		'htaccess_abuse'    => '.htaccess manipulation',
		'redirect_injection'=> 'Visitor redirection',
		'file_dropper'      => 'Creates new files/folders',
		'obfuscation'       => 'Hidden/encoded code',
		'cloaking'          => 'Cloaking (bots vs. humans)',
		'network'           => 'Remote code fetch',
		'disguise'          => 'Disguised file',
		'other'             => 'Other suspicious pattern',
		'modified'          => 'Differs from official release',
	);

	/**
	 * @param object[] $hits DB rows for a single file (must have ->category and ->risk_weight).
	 * @return array {
	 *   level: 'malicious'|'suspicious'|'info'
	 *   headline: string plain-language one-liner
	 *   explanations: string[] one per distinct category present, worst first
	 * }
	 */
	public static function summarize( $hits ) {
		$by_category = array();
		foreach ( $hits as $h ) {
			$cat = ! empty( $h->category ) ? $h->category : 'other';
			if ( ! isset( $by_category[ $cat ] ) || $h->risk_weight > $by_category[ $cat ] ) {
				$by_category[ $cat ] = $h->risk_weight;
			}
		}

		arsort( $by_category ); // highest weight first

		$confirmed = array();
		$other = array();
		foreach ( $by_category as $cat => $weight ) {
			$threshold = isset( self::$confirmed_categories[ $cat ] ) ? self::$confirmed_categories[ $cat ] : null;
			if ( $threshold !== null && $weight >= $threshold ) {
				$confirmed[ $cat ] = $weight;
			} else {
				$other[ $cat ] = $weight;
			}
		}

		if ( ! empty( $confirmed ) ) {
			$level = 'malicious';
			$primary_cat = array_key_first( $confirmed );
			$headline = 'Malicious: ' . self::$category_explanations[ $primary_cat ];
		} elseif ( ! empty( $other ) ) {
			$max_weight = max( $other );
			if ( $max_weight >= 5 ) {
				$level = 'suspicious';
				$headline = 'Suspicious, needs manual review: ' . self::$category_explanations[ array_key_first( $other ) ];
			} else {
				$level = 'info';
				$headline = 'Low-confidence: ' . self::$category_explanations[ array_key_first( $other ) ];
			}
		} else {
			$level = 'info';
			$headline = 'Flagged, but low confidence — likely worth a quick manual look.';
		}

		$explanations = array();
		foreach ( array_merge( $confirmed, $other ) as $cat => $weight ) {
			$explanations[] = array(
				'icon_label' => isset( self::$category_icons[ $cat ] ) ? self::$category_icons[ $cat ] : $cat,
				'text'       => isset( self::$category_explanations[ $cat ] ) ? self::$category_explanations[ $cat ] : '',
			);
		}

		return array(
			'level'        => $level,
			'headline'     => $headline,
			'explanations' => $explanations,
		);
	}
}
