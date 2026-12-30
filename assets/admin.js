/* speak2web AI Gateway admin JS */
(function ($) {
    'use strict';

    var data = window.spkwbAigData || {};

    function t(key, fallback) {
        return data[key] || fallback;
    }

    // ── Utility: basic HTML escaping ─────────────────────────────────────────
    function escHtml(str) {
        return String(str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    }

    function okHtml(msg) {
        return '<span class="aigateway-ok">&#10003; ' + escHtml(msg) + '</span>';
    }

    function errHtml(msg) {
        return '<span class="aigateway-err">&#10007; ' + escHtml(msg) + '</span>';
    }

    function warnHtml(msg) {
        return '<span class="aigateway-warn">? ' + escHtml(msg) + '</span>';
    }

    function dataText(res) {
        if (!res) return '';
        return (typeof res.data === 'string') ? res.data : JSON.stringify(res.data);
    }

    // ── Copy buttons ─────────────────────────────────────────────────────────
    $(document).on('click', '.aigateway-copy-btn', function () {
        var targetId = $(this).data('target');
        var input    = $('#' + targetId);
        if (!input.length) return;

        var value = input.val();
        if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(value);
        } else {
            input.trigger('select');
            document.execCommand('copy');
        }

        var btn = $(this);
        btn.addClass('copied').text(t('copied', 'Copied!'));
        setTimeout(function () {
            btn.removeClass('copied').text(t('copy_label', 'Copy'));
        }, 2000);
    });

    // ── Generate an access token ─────────────────────────────────────────────
    $(document).on('click', '#aigateway-generate-token', function () {
        var $btn      = $(this);
        var $field    = $('#aigateway-token-value');
        var $config   = $('#aigateway-mcp-server-config');
        var origLabel = $btn.text();

        $btn.prop('disabled', true).text(t('generating', 'Generating…'));

        $.post(data.ajax_url, {
            action:         'spkwb_aig_generate_token',
            nonce:          data.nonce,
            token_validity: $('#aigateway-token-validity').val()
        }).done(function (res) {
            if (res && res.success && res.data && res.data.token) {
                $field.val(res.data.token);
                if ($config.length) {
                    $config.val($config.val().replace('YOUR_TOKEN_HERE', res.data.token));
                }
            } else {
                window.alert(dataText(res) || t('token_failed', 'Could not generate a token.'));
            }
        }).fail(function () {
            window.alert(t('token_failed', 'Could not generate a token.'));
        }).always(function () {
            $btn.prop('disabled', false).text(origLabel);
        });
    });

    // ── Credential field "Change" link ───────────────────────────────────────
    $(document).on('click', '.aigateway-credential-change', function (e) {
        e.preventDefault();
        var targetId = $(this).data('target');
        $(this).closest('.aigateway-credential-mask').hide();
        $('#' + targetId).removeClass('aigateway-hidden').show().trigger('focus');
    });

    // ── Host compatibility re-check ──────────────────────────────────────────
    $(document).on('click', '#aigateway-host-recheck', function () {
        var $btn    = $(this);
        var $result = $('#aigateway-host-recheck-result');
        $btn.prop('disabled', true);
        $result.text(t('checking', 'Checking…'));

        $.post(data.ajax_url, {
            action: 'spkwb_aig_host_check',
            nonce:  data.nonce
        }, function (res) {
            $btn.prop('disabled', false);
            var status = (res && res.success && res.data) ? res.data.status : '';
            var detail = '';
            if (res && res.success && res.data && res.data.control) {
                detail = res.data.control.error || ('HTTP ' + res.data.control.code);
            }
            if (status === 'ok') {
                $result.html(okHtml(t('host_ok', 'Passed.')));
            } else if (status === 'blocked') {
                $result.html(errHtml(t('host_blocked', 'Still blocked by the host.')));
            } else if (status === 'restricted') {
                $result.html(errHtml(t('host_restricted', 'The discovery endpoint refused a normal request.') + (detail ? ' (' + detail + ')' : '')));
            } else {
                $result.html(warnHtml(t('host_unknown', 'No verdict.') + (detail ? ' (' + detail + ')' : '')));
            }
        }).fail(function () {
            $btn.prop('disabled', false);
            $result.html(errHtml(t('request_failed', 'Request failed.')));
        });
    });

    // ── EDD connection test ──────────────────────────────────────────────────
    $(document).on('click', '#aigateway-test-edd', function () {
        var $btn    = $(this);
        var $result = $('#aigateway-test-edd-result');
        $btn.prop('disabled', true);
        $result.text(t('testing', 'Testing…'));

        $.post(data.ajax_url, {
            action: 'spkwb_aig_test_edd',
            nonce:  data.nonce
        }, function (res) {
            $btn.prop('disabled', false);
            $result.html(res && res.success ? okHtml(dataText(res)) : errHtml(dataText(res)));
        }).fail(function () {
            $btn.prop('disabled', false);
            $result.html(errHtml(t('request_failed', 'Request failed.')));
        });
    });

    // ── Tool Tester (Diagnostics) ────────────────────────────────────────────
    $(document).on('change', '#aigateway-test-tool-name', function () {
        var toolName   = $(this).val();
        var $fieldsRow = $('#aigw-dynamic-fields-row');
        var $fields    = $('#aigw-dynamic-fields').empty();

        if (!toolName) {
            $fieldsRow.hide();
            return;
        }

        var diag      = window.spkwbAigDiagData || {};
        var schemaMap = diag.schema_map || {};
        var props     = schemaMap[toolName] || {};

        if (Object.keys(props).length === 0) {
            $fields.append($('<em>').text(t('no_inputs', 'No input fields for this tool.')));
            $fieldsRow.show();
            return;
        }

        $.each(props, function (fieldId, def) {
            var isRequired = def && def.required === true;
            var label      = (def && def.description) ? def.description : fieldId;

            var $row   = $('<div class="aigateway-field-row">');
            var $label = $('<label>').attr('for', 'aigw-field-' + fieldId);
            $label.append($('<strong>').text(fieldId));
            if (isRequired) {
                $label.append(' ').append($('<span class="aigateway-required">').text('*'));
            }
            $label.append('<br>').append($('<small>').text(label));
            $row.append($label);

            var $input = $('<input type="text" class="regular-text aigw-field-input">')
                .attr('id', 'aigw-field-' + fieldId)
                .attr('data-field', fieldId)
                .attr('placeholder', isRequired ? t('required', 'Required') : t('optional', 'Optional'));

            $row.append('<br>').append($input);
            $fields.append($row);
        });

        $fieldsRow.show();
    });

    $(document).on('click', '#aigateway-run-test', function () {
        var $btn     = $(this);
        var $spinner = $('#aigateway-test-spinner');
        var $result  = $('#aigateway-test-result');
        var $output  = $('#aigateway-test-output');
        var tool     = $('#aigateway-test-tool-name').val();

        if (!tool) {
            window.alert(t('select_tool', 'Please select a tool.'));
            return;
        }

        var input = {};
        $('.aigw-field-input').each(function () {
            var key = $(this).data('field');
            var val = $.trim($(this).val());
            if (val) input[key] = val;
        });

        $btn.prop('disabled', true);
        $spinner.addClass('is-active');
        $result.hide();

        $.post(data.ajax_url, {
            action: 'spkwb_aig_run_tool_test',
            nonce:  data.nonce,
            tool:   tool,
            input:  JSON.stringify(input)
        }, function (res) {
            $btn.prop('disabled', false);
            $spinner.removeClass('is-active');
            $result.show();
            if (res && res.success) {
                $output.text(JSON.stringify(res.data, null, 2));
            } else {
                $output.text('Error: ' + dataText(res));
            }
        }).fail(function () {
            $btn.prop('disabled', false);
            $spinner.removeClass('is-active');
            $result.show();
            $output.text(t('request_failed', 'Request failed.'));
        });
    });

    // ── Unblock IP ───────────────────────────────────────────────────────────
    $(document).on('click', '.aigateway-unblock-ip', function () {
        var $btn = $(this);
        $btn.prop('disabled', true);

        $.post(data.ajax_url, {
            action: 'spkwb_aig_unblock_ip',
            nonce:  data.nonce,
            ip:     $btn.data('ip')
        }, function (res) {
            if (res && res.success) {
                $btn.closest('tr').fadeOut(300, function () { $(this).remove(); });
            } else {
                $btn.prop('disabled', false);
                window.alert(dataText(res) || t('failed', 'Failed.'));
            }
        });
    });

    // ── Revoke tokens ────────────────────────────────────────────────────────
    $(document).on('click', '#aigateway-revoke-btn', function () {
        var $btn    = $(this);
        var $result = $('#aigateway-revoke-result');
        var user    = $.trim($('#aigateway-revoke-user').val());

        if (!user) {
            window.alert(t('enter_user', 'Enter a username or email.'));
            return;
        }

        $btn.prop('disabled', true);
        $result.text('…');

        $.post(data.ajax_url, {
            action: 'spkwb_aig_revoke_tokens',
            nonce:  data.nonce,
            user:   user
        }, function (res) {
            $btn.prop('disabled', false);
            $result.html(res && res.success ? okHtml(dataText(res)) : errHtml(dataText(res)));
        });
    });

    // ── Clear debug log ──────────────────────────────────────────────────────
    $(document).on('click', '#aigateway-clear-log', function () {
        var $btn = $(this);
        $btn.prop('disabled', true);

        $.post(data.ajax_url, {
            action: 'spkwb_aig_clear_debug_log',
            nonce:  data.nonce
        }, function (res) {
            if (res && res.success) {
                $btn.closest('.aigateway-tab-content').find('table').fadeOut(300, function () {
                    $(this).remove();
                });
                $btn.remove();
            } else {
                $btn.prop('disabled', false);
            }
        });
    });

})(jQuery);
