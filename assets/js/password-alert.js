/**
 * guard25: blocking alert for compromised passwords on the user screens.
 *
 * - Checks the new password before the form is sent and opens the alert
 *   instead of sending a compromised password.
 * - Opens the alert on load when the server just rejected a password.
 * - The only way out is "Choose a different password": no close button,
 *   Escape does nothing, focus cannot leave the alert.
 */
( function () {
	'use strict';

	var config = window.guard25PasswordAlert || {};
	var modal = document.getElementById( 'guard25-pw-alert' );
	var form = document.getElementById( 'your-profile' ) || document.getElementById( 'createuser' );
	var pass1 = document.getElementById( 'pass1' );

	if ( ! modal ) {
		return;
	}

	var fixButton = modal.querySelector( '.g25-pw-alert-fix' );
	var countEl = modal.querySelector( '.g25-pw-count' );
	var verified = false;

	function isOpen() {
		return ! modal.hidden;
	}

	function open( count ) {
		if ( count && countEl ) {
			countEl.textContent = count;
		}
		modal.hidden = false;
		document.body.classList.add( 'g25-pw-alert-open' );
		fixButton.focus();
	}

	function close() {
		modal.hidden = true;
		document.body.classList.remove( 'g25-pw-alert-open' );
	}

	function strongPassword() {
		// No backslash: WordPress does not allow it in passwords.
		var chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*()-_=+';
		var values = new Uint32Array( 20 );
		var out = '';
		var i;
		window.crypto.getRandomValues( values );
		for ( i = 0; i < values.length; i++ ) {
			out += chars.charAt( values[ i ] % chars.length );
		}
		return out;
	}

	// Keep the user inside the alert.
	modal.addEventListener( 'keydown', function ( event ) {
		if ( 'Escape' === event.key || 'Tab' === event.key ) {
			event.preventDefault();
			event.stopPropagation();
			fixButton.focus();
		}
	} );
	document.addEventListener( 'focusin', function ( event ) {
		if ( isOpen() && ! modal.contains( event.target ) ) {
			fixButton.focus();
		}
	} );

	// The only action: replace the password.
	fixButton.addEventListener( 'click', function () {
		var reveal = document.querySelector( 'button.wp-generate-pw' );
		var weak = document.querySelector( 'input[name="pw_weak"]' );
		var wrap;

		close();

		if ( weak ) {
			weak.checked = false;
		}

		if ( reveal && null !== reveal.offsetParent ) {
			// Password field still closed: WordPress opens it with a generated strong password.
			reveal.click();
		} else if ( pass1 ) {
			pass1.value = ( window.crypto && window.crypto.getRandomValues ) ? strongPassword() : '';
			pass1.dispatchEvent( new Event( 'input', { bubbles: true } ) );
		}

		if ( pass1 ) {
			wrap = pass1.closest( '.wp-pwd' ) || pass1.parentNode;
			if ( wrap ) {
				wrap.classList.add( 'g25-pw-invalid' );
			}
			window.setTimeout( function () {
				pass1.focus();
				pass1.select();
			}, 50 );
		}
	} );

	if ( pass1 ) {
		pass1.addEventListener( 'input', function () {
			var wrap = pass1.closest( '.wp-pwd' ) || pass1.parentNode;
			if ( wrap ) {
				wrap.classList.remove( 'g25-pw-invalid' );
			}
		} );
	}

	// The server rejected the password on the last save.
	if ( '1' === modal.getAttribute( 'data-open' ) ) {
		open( '' );
	}

	// Check before the form is sent.
	if ( ! form || ! pass1 || ! config.ajaxUrl || ! window.fetch || ! window.URLSearchParams ) {
		return;
	}

	function send( submitter ) {
		// requestSubmit() fires the submit event synchronously: let that one
		// through, then check again if the browser did not navigate away.
		verified = true;
		try {
			if ( form.requestSubmit ) {
				if ( submitter ) {
					form.requestSubmit( submitter );
				} else {
					form.requestSubmit();
				}
			} else {
				form.submit();
			}
		} finally {
			verified = false;
		}
	}

	form.addEventListener( 'submit', function ( event ) {
		var submitter = event.submitter || null;
		var body;

		if ( verified || pass1.disabled || '' === pass1.value ) {
			return;
		}

		event.preventDefault();

		body = new window.URLSearchParams();
		body.append( 'action', config.action );
		body.append( '_ajax_nonce', config.nonce );
		body.append( 'password', pass1.value );
		body.append( 'screen', modal.getAttribute( 'data-screen' ) || '' );

		window.fetch( config.ajaxUrl, { method: 'POST', credentials: 'same-origin', body: body } )
			.then( function ( response ) {
				return response.json();
			} )
			.then( function ( result ) {
				if ( result && result.success && result.data && result.data.leaked ) {
					open( result.data.count );
					return;
				}
				send( submitter );
			} )
			.catch( function () {
				send( submitter ); // The server checks again on save.
			} );
	} );
}() );
