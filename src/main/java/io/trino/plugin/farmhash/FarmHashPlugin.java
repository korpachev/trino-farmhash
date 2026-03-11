package io.trino.plugin.farmhash;

import io.trino.spi.Plugin;

import java.util.Set;

public class FarmHashPlugin
        implements Plugin
{
    @Override
    public Set<Class<?>> getFunctions()
    {
        return Set.of(FarmHashFunctions.class);
    }
}
