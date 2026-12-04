target("NoEssentialDecapitation")
    add_deps("commonlibf4")
    add_rules("commonlibf4.plugin", {
        basename = "NoEssentialDecapitation",
        author = "SOLO",
        description = "Prevent decapitation of Essential/Protected NPCs"
    })
    add_files("src/*.cpp")
    add_packages("spdlog", "fmt")
    add_includedirs("src")
