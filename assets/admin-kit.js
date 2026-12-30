/*
 * speak2web AI Gateway admin kit — tiny behavior for the settings pages.
 * No dependencies. The Save bar says "Unsaved changes" once a field in its
 * form changes.
 */
( function () {
	'use strict';

	function init() {
		document.querySelectorAll( '.spkwb-aig-kit' ).forEach( function ( kit ) {
			var form = kit.closest( 'form' ) || kit.querySelector( 'form' );
			if ( ! form || form.getAttribute( 'data-spkwb-kit-ready' ) ) return;
			form.setAttribute( 'data-spkwb-kit-ready', '1' );

			var bar = form.querySelector( '.spkwb-aig-kit-savebar' );
			var state = bar ? bar.querySelector( '.spkwb-aig-kit-savebar__state' ) : null;
			function onChange() {
				if ( bar && state && ! bar.classList.contains( 'is-dirty' ) ) {
					bar.classList.add( 'is-dirty' );
					state.textContent = bar.getAttribute( 'data-dirty-label' ) || '';
				}
			}
			form.addEventListener( 'change', onChange );
			form.addEventListener( 'input', onChange );
		} );
	}

	if ( document.readyState === 'loading' ) {
		document.addEventListener( 'DOMContentLoaded', init );
	} else {
		init();
	}
}() );
