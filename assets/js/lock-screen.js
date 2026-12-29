/**
 * guard25 lock screen: show/hide, generate a strong password, match check.
 */
( function () {
	'use strict';

	var pass1 = document.getElementById( 'g25-pass1' );
	var pass2 = document.getElementById( 'g25-pass2' );
	var toggle = document.querySelector( '.g25-toggle' );
	var generate = document.querySelector( '.g25-generate' );

	if ( ! pass1 || ! pass2 ) {
		return;
	}

	function setVisible( visible ) {
		pass1.type = visible ? 'text' : 'password';
		pass2.type = visible ? 'text' : 'password';
		if ( toggle ) {
			toggle.textContent = visible ? toggle.getAttribute( 'data-hide' ) : toggle.getAttribute( 'data-show' );
		}
	}

	function checkMatch() {
		var mismatch = pass2.value !== '' && pass1.value !== pass2.value;
		pass2.setCustomValidity( mismatch ? pass2.getAttribute( 'data-mismatch' ) : '' );
	}

	if ( toggle ) {
		toggle.addEventListener( 'click', function () {
			setVisible( pass1.type === 'password' );
		} );
	}

	if ( generate ) {
		if ( window.crypto && window.crypto.getRandomValues ) {
			generate.addEventListener( 'click', function () {
				// No backslash: WordPress does not allow it in passwords.
				var chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*()-_=+';
				var values = new Uint32Array( 20 );
				var password = '';
				var i;

				window.crypto.getRandomValues( values );
				for ( i = 0; i < values.length; i++ ) {
					password += chars.charAt( values[ i ] % chars.length );
				}

				pass1.value = password;
				pass2.value = password;
				checkMatch();
				setVisible( true );
				pass1.focus();
				pass1.select();
			} );
		} else {
			generate.hidden = true;
		}
	}

	pass1.addEventListener( 'input', checkMatch );
	pass2.addEventListener( 'input', checkMatch );
}() );
