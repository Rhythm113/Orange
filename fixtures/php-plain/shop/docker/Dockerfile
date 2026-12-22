# Orange fixture php-plain/shop: the web server (D48). PHP 8.4 with Apache,
# pinned by digest; mysqli is compiled from the source in the image, so the
# build downloads nothing more.
# Author: Rhythm113
FROM php:8.4-apache@sha256:1811802e779f3f1926156ff8d1b299437cc161cd8272c2db0144bb79273fcff9
RUN docker-php-ext-install mysqli
# The production php.ini, as on a real server: errors answer 500 instead of
# being shown, and output is buffered, so a page can start a session after
# its header.
RUN cp "$PHP_INI_DIR/php.ini-production" "$PHP_INI_DIR/php.ini"
COPY apache.conf /etc/apache2/sites-available/000-default.conf
