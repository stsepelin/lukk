<?php

declare(strict_types=1);

arch('package classes remain extensible', function () {
    expect('Lukk')->classes()->not->toBeFinal();
});
