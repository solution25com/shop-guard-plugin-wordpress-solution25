( function () {
	'use strict';

	var PREFIX = '#guard25-key=';
	var KEY = /^S25WP[0-9A-Z]{24}$/;

	function clean( value ) {
		return String( value || '' ).replace( /^\s+|\s+$/g, '' ).toUpperCase();
	}

	function isKey( value ) {
		return KEY.test( clean( value ).replace( /[\s-]+/g, '' ) );
	}

	function takeKeyFromAddress() {
		var hash = window.location.hash || '';
		var raw;
		if ( 0 !== hash.indexOf( PREFIX ) ) {
			return null;
		}
		if ( window.history && 'function' === typeof window.history.replaceState ) {
			window.history.replaceState( window.history.state, document.title, window.location.pathname + window.location.search );
		}
		raw = hash.slice( PREFIX.length );
		try {
			raw = decodeURIComponent( raw );
		} catch ( e ) {
			return '';
		}
		return clean( raw ).slice( 0, 48 );
	}

	function setup( form ) {
		var input = form.querySelector( 'input[name="license_key"]' );
		var consent = form.querySelector( '[data-g25-consent]' );
		var noKey = form.querySelector( '[data-g25-nokey]' );
		var button = form.querySelector( '[type="submit"]' );
		var reveal = form.hasAttribute( 'data-g25-reveal' );

		function update() {
			var empty = ! input || '' === clean( input.value );
			if ( reveal && consent ) {
				consent.hidden = empty;
			}
			if ( noKey ) {
				noKey.hidden = ! empty;
			}
			if ( button ) {
				button.setAttribute( 'data-ready', ! input || isKey( input.value ) ? 'true' : 'false' );
			}
		}

		form.addEventListener( 'input', update );
		form.addEventListener( 'change', update );
		update();

		return {
			form: form,
			input: input,
			update: update,
		};
	}

	function init() {
		var forms = Array.prototype.map.call( document.querySelectorAll( '.guard25-license form[data-g25-form]' ), setup );
		var key = takeKeyFromAddress();
		var target = null;
		var status;
		var error;
		var i;

		if ( null === key ) {
			return;
		}
		for ( i = 0; i < forms.length; i++ ) {
			if ( forms[ i ].input && forms[ i ].form.hasAttribute( 'data-g25-key-form' ) ) {
				target = forms[ i ];
				break;
			}
		}
		if ( ! target ) {
			return;
		}
		status = target.form.querySelector( '[data-g25-status]' );

		if ( ! isKey( key ) ) {
			if ( status ) {
				status.textContent = target.form.getAttribute( 'data-g25-invalid' ) || '';
			}
			target.input.focus();
			return;
		}

		error = target.form.querySelector( '[data-g25-error]' );
		if ( error ) {
			error.parentNode.removeChild( error );
		}
		target.input.removeAttribute( 'aria-invalid' );
		target.input.removeAttribute( 'aria-describedby' );

		target.input.value = key;
		target.update();
		document.querySelector( '.guard25-license' ).setAttribute( 'data-g25-view', 'key' );
		if ( status ) {
			status.textContent = target.form.getAttribute( 'data-g25-filled' ) || '';
		}
		target.input.focus();
	}

	if ( 'loading' === document.readyState ) {
		document.addEventListener( 'DOMContentLoaded', init );
	} else {
		init();
	}
}() );
