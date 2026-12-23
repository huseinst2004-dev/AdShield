package com.adshield.data

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase

@Database(
    entities = [BlockedRule::class, FilterSource::class, ObservedCandidate::class, AppStat::class, DnsLogEntry::class],
    version = 1,
    exportSchema = false
)
abstract class AppDatabase : RoomDatabase() {
    abstract fun dao(): AdShieldDao

    companion object {
        fun build(context: Context): AppDatabase =
            Room.databaseBuilder(context, AppDatabase::class.java, "adshield.db")
                .fallbackToDestructiveMigration() // بيانات قابلة لإعادة البناء من القوائم
                .build()
    }
}
