# JWT Encoder / Decoder — Chrome Extension

A lightweight Manifest V3 Chrome extension for decoding and encoding JWTs from a browser popup.

## Features

- Decode JWT header, payload and signature.
- Encode and HMAC-sign JWTs using:
  - HS256
  - HS384
  - HS512
- Copy results with one click.
- Download the decoded Payload as a standalone interactive JSON Tree HTML file.
- No external libraries.
- No network requests.
- No backend.
- Processing happens locally in the browser.

## Installation

1. Extract the ZIP file.
2. Open Chrome and navigate to `chrome://extensions`.
3. Enable **Developer mode**.
4. Click **Load unpacked**.
5. Select the extracted `jwt_encoder_decoder_extension` folder.
6. Pin **JWT Encoder / Decoder** to the toolbar.

## Important security note

Decoding a JWT does not validate its signature. The Decode tab explicitly reports that the signature is not verified.

For Encode, the secret is used only in the popup and is not transmitted anywhere. Nevertheless, avoid pasting production secrets into untrusted environments and treat copied JWTs as sensitive credentials.

## Supported JWT type

The encoder currently implements standard HMAC-signed JWTs with HS256/HS384/HS512. RS256/RS384/RS512 and ES256/ES384/ES512 can be added later if asymmetric key import/export is required.
