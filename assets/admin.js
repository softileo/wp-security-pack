jQuery(function ($) {
	'use strict';

	function post(action) {
		return $.post(MWS.ajax, { action: action, nonce: MWS.nonce });
	}

	$(document).on('submit', 'form[data-confirm]', function () {
		return window.confirm($(this).data('confirm'));
	});

	$(document).on('click', '.mws-banner-close', function () {
		$(this).closest('.mws-banner').remove();
		post('mws_hide_banner');
	});

	var $scan = $('#mws-scan');
	var $status = $('#mws-scan-status');
	var failures = 0;

	function show(state) {
		var percent = state.total ? Math.round(100 * state.done / state.total) : 0;
		$('#mws-progress').prop('hidden', false).find('i').css('width', percent + '%');
		$status.text(state.done + ' of ' + state.total + ' files checked, ' + state.findings + ' finding(s).');
	}

	function fail(message) {
		$status.text(message);
		$scan.prop('disabled', false).text('Resume scan').data('running', 1);
	}

	function step() {
		post('mws_scan_step').done(function (res) {
			if (!res.success || res.data.status === 'failed') {
				return fail('The scan stopped. Start it again.');
			}
			failures = 0;
			show(res.data);
			if (res.data.status === 'running') {
				step();
			} else {
				window.location.reload();
			}
		}).fail(function () {
			failures++;
			if (failures < 4) {
				return window.setTimeout(step, 3000);
			}
			fail('The server stopped responding. Press Resume to continue where it left off.');
		});
	}

	$scan.on('click', function () {
		failures = 0;
		$scan.prop('disabled', true).text('Scanning…');
		if (Number($scan.data('running')) === 1) {
			return step();
		}
		$status.text('Listing files…');
		post('mws_scan_start').done(function (res) {
			if (!res.success) {
				return fail(res.data);
			}
			show(res.data);
			step();
		}).fail(function () {
			fail('Could not start the scan.');
		});
	});

	if (Number($scan.data('running')) === 1) {
		$scan.text('Resume scan');
	}

	var qr = document.getElementById('mws-qr');
	if (qr && window.qrcode) {
		var code = window.qrcode(0, 'M');
		code.addData(qr.getAttribute('data-uri'));
		code.make();
		qr.innerHTML = code.createSvgTag({ cellSize: 4, margin: 2, scalable: true });
	}
});
