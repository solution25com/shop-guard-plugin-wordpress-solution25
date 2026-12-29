/**
 * guard25 two-factor setup: draws the QR code in the browser (the secret
 * never leaves this site) and handles the recovery code buttons.
 */
( function () {
	'use strict';

	// QR code.
	var qrBox = document.querySelector( '.g25-2fa-qr[data-uri]' );
	if ( qrBox && typeof window.qrcode === 'function' ) {
		var qr = window.qrcode( 0, 'M' );
		qr.addData( qrBox.getAttribute( 'data-uri' ) );
		qr.make();
		// The library builds the SVG from numbers only; the title is escaped by it.
		qrBox.innerHTML = qr.createSvgTag( {
			cellSize: 5,
			margin: 16,
			scalable: true,
			title: qrBox.getAttribute( 'data-title' ) || ''
		} );
	}

	// Recovery codes.
	var list = document.querySelector( '.g25-2fa-codes' );
	if ( ! list ) {
		return;
	}

	var codes = Array.prototype.map.call( list.querySelectorAll( 'code' ), function ( el ) {
		return el.textContent.trim();
	} );
	var text = ( list.getAttribute( 'data-heading' ) || '' ) + '\n\n' + codes.join( '\n' ) + '\n';

	var download = document.querySelector( '.g25-2fa-download' );
	var copy = document.querySelector( '.g25-2fa-copy' );
	var print = document.querySelector( '.g25-2fa-print' );
	var saved = document.querySelector( '.g25-2fa-saved' );
	var proceed = document.querySelector( '.g25-2fa-continue' );

	if ( download && window.Blob && window.URL && window.URL.createObjectURL ) {
		download.hidden = false;
		download.addEventListener( 'click', function () {
			var url = window.URL.createObjectURL( new window.Blob( [ text ], { type: 'text/plain' } ) );
			var link = document.createElement( 'a' );
			link.href = url;
			link.download = download.getAttribute( 'data-filename' ) || 'recovery-codes.txt';
			document.body.appendChild( link );
			link.click();
			document.body.removeChild( link );
			window.setTimeout( function () {
				window.URL.revokeObjectURL( url );
			}, 1000 );
		} );
	}

	if ( copy && navigator.clipboard && navigator.clipboard.writeText ) {
		copy.hidden = false;
		copy.addEventListener( 'click', function () {
			navigator.clipboard.writeText( text ).then( function () {
				copy.textContent = copy.getAttribute( 'data-done' ) || copy.textContent;
			} );
		} );
	}

	if ( print && window.print ) {
		print.hidden = false;
		print.addEventListener( 'click', function () {
			window.print();
		} );
	}

	// Continue only after confirming the codes were saved.
	if ( saved && proceed ) {
		var update = function () {
			proceed.classList.toggle( 'is-disabled', ! saved.checked );
			proceed.setAttribute( 'aria-disabled', saved.checked ? 'false' : 'true' );
		};
		proceed.addEventListener( 'click', function ( event ) {
			if ( ! saved.checked ) {
				event.preventDefault();
				saved.focus();
				saved.parentNode.classList.add( 'g25-2fa-confirm-missing' );
			}
		} );
		saved.addEventListener( 'change', function () {
			saved.parentNode.classList.remove( 'g25-2fa-confirm-missing' );
			update();
		} );
		update();
	}
}() );
