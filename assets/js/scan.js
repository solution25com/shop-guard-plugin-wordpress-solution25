/**
 * guard25 scan screen: asks for one scan step after the other and shows the progress.
 */
( function () {
	'use strict';

	var config = window.guard25Scan;
	var box = document.querySelector( '.guard25-scan-progress' );
	if ( ! config || ! box ) {
		return;
	}
	var bar = box.querySelector( 'progress' );
	var status = box.querySelector( '.guard25-scan-status' );
	var buttons = document.querySelectorAll( '[data-guard25-scan]' );

	function show( text, step, steps ) {
		box.hidden = false;
		status.textContent = text;
		if ( steps ) {
			bar.value = Math.round( ( ( step - 1 ) / steps ) * 100 );
		} else {
			bar.removeAttribute( 'value' );
		}
	}

	function run( type ) {
		var body = new FormData();
		body.append( 'action', 'guard25_scan' );
		body.append( '_ajax_nonce', config.nonce );
		if ( type ) {
			body.append( 'type', type );
		}
		fetch( config.url, { method: 'POST', body: body, credentials: 'same-origin' } )
			.then( function ( response ) {
				return response.json();
			} )
			.then( function ( json ) {
				if ( ! json || ! json.success ) {
					throw new Error( 'scan' );
				}
				var p = json.data;
				if ( p.done ) {
					bar.value = 100;
					status.textContent = config.i18n.done;
					window.location.reload();
					return;
				}
				show( p.phase + ' – ' + p.files + ' ' + config.i18n.files + ', ' + p.new + ' ' + config.i18n.found, p.step, p.steps );
				run( '' );
			} )
			.catch( function () {
				status.textContent = config.i18n.failed;
			} );
	}

	Array.prototype.forEach.call( buttons, function ( button ) {
		button.addEventListener( 'click', function () {
			Array.prototype.forEach.call( buttons, function ( b ) {
				b.disabled = true;
			} );
			show( config.i18n.starting, 0, 0 );
			run( button.getAttribute( 'data-guard25-scan' ) );
		} );
	} );

	if ( box.getAttribute( 'data-running' ) ) {
		show( status.textContent, 0, 0 );
		run( '' );
	}
} )();
